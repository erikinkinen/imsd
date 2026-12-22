// SPDX-License-Identifier: GPL-3.0-only
#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

import std;

#include "mtk/policy.hpp"

namespace imsd::mtk_soc {

RtpPolicy::~RtpPolicy() { if (fd_ >= 0) close(fd_); }

bool RtpPolicy::Request(const std::string& local, int sport, const std::string& peer, int dport,
                        const char* path) {
    struct stat st{};
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (fd_ >= 0 || std::strlen(path) >= sizeof(addr.sun_path) ||
        lstat(path, &st) || !S_ISSOCK(st.st_mode) || st.st_uid != geteuid() ||
        (st.st_mode & 07777) != 0600) return false;
    std::memcpy(addr.sun_path, path, std::strlen(path) + 1);
    fd_ = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd_ < 3 || connect(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) ||
        !Trusted(fd_) || !Send(std::format("OPEN {} {} {} {}", local, sport, peer, dport)))
        return false;
    pollfd gate{fd_, POLLIN, 0};
    char reply[2];
    return poll(&gate, 1, 3000) == 1 && gate.revents == POLLIN &&
           recv(fd_, reply, sizeof(reply), MSG_TRUNC | MSG_DONTWAIT) == 2 &&
           reply[0] == 'O' && reply[1] == 'K' && Alive();
}

bool RtpPolicy::Adopt(int fd) {
    if (fd_ >= 0 || fd < 3 || fcntl(fd, F_SETFD, FD_CLOEXEC) || !Trusted(fd)) return false;
    fd_ = fd;
    return Alive();
}

bool RtpPolicy::Alive() const {
    pollfd gate{fd_, POLLIN, 0};
    return fd_ >= 0 && poll(&gate, 1, 0) == 0;
}

bool RtpPolicy::Report(std::string_view codec, std::uint64_t tx, std::uint64_t rx,
                       std::uint64_t mic, std::uint64_t played) const {
    return Send(std::format("RTP {} {} {} {} {}", codec, tx, rx, mic, played));
}

bool RtpPolicy::Trusted(int fd) {
    int type = 0;
    ucred peer{};
    socklen_t len = sizeof(type);
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &len) || type != SOCK_SEQPACKET) return false;
    len = sizeof(peer);
    return !getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) &&
           len == sizeof(peer) && peer.pid > 0 && peer.uid == geteuid();
}

bool RtpPolicy::Send(const std::string& packet) const {
    return send(fd_, packet.data(), packet.size(), MSG_DONTWAIT | MSG_NOSIGNAL) ==
           static_cast<ssize_t>(packet.size());
}

} // namespace imsd::mtk_soc
