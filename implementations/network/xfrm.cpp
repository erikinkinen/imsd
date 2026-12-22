// SPDX-License-Identifier: GPL-3.0-only
#include <fcntl.h>
#include <gio/gio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

import std;

#include "network/xfrm.hpp"

namespace imsd::network {

void RecordStep(RegistrationStep step, int code) {
    constexpr const char* labels[] = {"initial", "initial-response", "card", "security", "protected", "protected-response"};
    if (geteuid() != 0) return;
    std::string line = labels[static_cast<unsigned>(step)];
    if (code >= 100 && code <= 699) line += std::format(" {}", code);
    line += '\n';
    int fd = open("/run/imsd/registration", O_WRONLY | O_APPEND | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return;
    struct stat st{};
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
        (st.st_mode & 0777) == 0600 && st.st_size < 4096) {
        auto n = write(fd, line.data(), line.size());
        (void)n;
    }
    close(fd);
}

// Feed iproute2 state additions over a private pipe. An argv containing
// session keys would be visible to local readers of /proc.
bool InstallState(const std::vector<std::string>& cmd) {
    if (cmd.size() != 23 || cmd[0] != "ip" || cmd[1] != "xfrm" ||
        cmd[2] != "state" || cmd[3] != "add" || cmd[16] != "auth-trunc" ||
        cmd[20] != "enc") return false;
    std::string input;
    input.reserve(1024);
    for (size_t i = 1; i < cmd.size(); ++i) {
        const auto& s = cmd[i];
        if (s.empty() && !(i == 22 && cmd[21] == "cipher_null")) return false;
        if (s.size() > 128 || s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_:().") != std::string::npos)
            return false;
        if (i > 1) input += ' ';
        input += s.empty() ? "0x" : s;
    }
    input += '\n';
    auto flags = static_cast<GSubprocessFlags>(G_SUBPROCESS_FLAGS_STDIN_PIPE |
                                                G_SUBPROCESS_FLAGS_STDOUT_SILENCE |
                                                G_SUBPROCESS_FLAGS_STDERR_SILENCE);
    GSubprocess* proc = g_subprocess_new(flags, nullptr, "ip", "-batch", "-", nullptr);
    bool ok = proc && g_subprocess_communicate_utf8(proc, input.c_str(), nullptr, nullptr, nullptr, nullptr)
                   && g_subprocess_get_successful(proc);
    if (proc) g_object_unref(proc);
    explicit_bzero(input.data(), input.size());
    return ok;
}

} // namespace imsd::network
