// SPDX-License-Identifier: GPL-3.0-only
#include <cstdio>
#include <format>
#include <string>
#include <vector>
#include <string.h>
#include <gio/gio.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#include "network/xfrm.hpp"

int main(int argc, char** argv) {
    if (argc != 2 || std::string(argv[1]) != "--fake-ip") return 2;
    using imsd::network::InstallState;
    // All values are synthetic. CI substitutes a pipe reader for iproute2.
    std::vector<std::string> command = {
        "ip", "xfrm", "state", "add",
        "src", "2001:db8::1", "dst", "2001:db8::2",
        "proto", "esp", "spi", "70000", "mode", "transport", "reqid", "1",
        "auth-trunc", "hmac(sha1)", "0x00000000000000000000000000000000", "96",
        "enc", "cbc(aes)", "0x00000000000000000000000000000000"
    };
    if (!InstallState(command)) return 1;
    command[11] = "70001";
    command[21] = "cipher_null";
    command[22] = "";
    if (!InstallState(command)) return 2;
    command[5] += "\nxfrm state list";
    if (InstallState(command)) return 3;
    command[5] = "2001:db8::1";
    command[3] = "list";
    if (InstallState(command)) return 4;
    command.clear();
    if (InstallState(command)) return 5;
    return 0;
}
