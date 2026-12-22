// SPDX-License-Identifier: GPL-3.0-only
// Fake iproute2 and a harmless close-on-exec fd. No interfaces or routes
// are needed to exercise partial failure and interface replacement.
#include <arpa/inet.h>
#include <errno.h>
#include <time.h>
#include <string.h>
#include <net/if.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
import std;
#include "mtk/link.hpp"

namespace {
using imsd::mtk_soc::Link;
using imsd::mtk_soc::Media;
using imsd::mtk_soc::link::Args;
using imsd::mtk_soc::link::Address;
constexpr char Local[] = "2001:db8:1::1";
constexpr char Peer[] = "2001:db8:2::1";

void Check(bool ok, const char* message) {
    if (!ok) throw std::logic_error(message);
}

template<typename F>
void Refused(F action) {
    try { action(); }
    catch (const std::runtime_error&) { return; }
    throw std::logic_error("accepted an invalid RTP setup");
}

void Exercise(std::string_view failure) {
    unsigned index = 7;
    Link::System fake;
    fake.index = [&] { return index; };
    fake.read = [](const std::string&) { return "0\n"; };
    fake.write = [](const std::string&, const std::string&) {};
    fake.ip = [](const Args&) { return ""; };
    Link link(std::move(fake));
    link.Configure(Local, {Peer}, [] { return false; });

    const Args route{"-6", "route", "add", "2001:db8:2::1/128", "dev", "ccmni-ims0",
                     "src", Local, "table", "1074"};
    const Args rule{"-6", "rule", "add", "pref", "10740", "from", "2001:db8:1::1/128",
                    "to", "2001:db8:2::1/128", "oif", "ccmni-ims0", "ipproto", "udp",
                    "sport", "50004", "dport", "23000", "lookup", "1074"};
    const Args lookup{"-6", "-N", "-o", "route", "get", Peer, "from", Local,
                      "oif", "ccmni-ims0", "ipproto", "udp", "sport", "50004", "dport", "23000"};
    int fd = -1;
    bool connected = false;
    bool deleteFailed = false;
    std::vector<Args> changes;
    Media::System system;
    system.ip = [&](const Args& cmd) -> std::string {
        if (cmd == Args{"-6", "-N", "-o", "rule", "show"}) {
            if (failure == "priority") return "10740:\tfrom all lookup 254\n";
            if (failure == "lookup busy") return "101:\tfrom all lookup 1074\n";
            return "0:\tfrom all lookup 255\n107400: from all lookup 10740\n";
        }
        if (cmd == Args{"-6", "-N", "-o", "route", "show", "table", "all"})
            return failure == "table busy" ? "default dev wlan0 table 1074\n" : "default dev wlan0 table 10740\n";
        if (cmd == lookup) {
            if (failure == "device") return "dev ccmni-ims01 table 1074 src 2001:db8:1::1";
            if (failure == "source") return "dev ccmni-ims0 table 1074 src 2001:db8:1::10";
            if (failure == "table") return "dev ccmni-ims0 table 10740 src 2001:db8:1::1";
            if (failure == "missing") return "dev ccmni-ims0 src 2001:db8:1::1";
            if (failure == "multiple") return "dev ccmni-ims0 table 1074 src 2001:db8:1::1\ndev wlan0\n";
            return "2001:db8:2::1 from 2001:db8:1::1 dev ccmni-ims0 table 1074 src 2001:db8:1::1 metric 1024 pref medium\n";
        }
        if (cmd == rule || cmd == route) {
            if (failure == cmd[1]) throw std::runtime_error("ip add failed");
        } else {
            Check(cmd.at(2) == "del", "unexpected command");
            if (failure == "delete" && cmd.at(1) == "rule" && !deleteFailed) {
                deleteFailed = true;
                throw std::runtime_error("ip del failed");
            }
        }
        changes.push_back(cmd);
        return "";
    };
    system.bind = [&](const sockaddr_in6& addr) {
        Check(ntohs(addr.sin6_port) == 50004 && Address(addr.sin6_addr) == Local, "bind address");
        if (failure == "bind") throw std::runtime_error("bind failed");
        fd = open("/dev/null", O_RDONLY | O_CLOEXEC);
        Check(fd >= 3, "test descriptor");
        return fd;
    };
    system.connect = [&](int sock, const sockaddr_in6& addr) {
        Check(sock == fd && ntohs(addr.sin6_port) == 23000 && Address(addr.sin6_addr) == Peer, "peer");
        if (failure == "connect") throw std::runtime_error("connect failed");
        connected = true;
    };
    {
        Media media(std::move(system));
        for (auto port : {-1, 0, 1023, 65536})
            Refused([&] { media.Open(link, Local, Peer, port); });
        for (const char* peer : {"::1", "::", "::ffff:192.0.2.1", "fe80::4", Local})
            Refused([&] { media.Open(link, Local, peer, 23000); });
        Check(changes.empty() && fd == -1, "invalid endpoint modified link");

        if (failure == "ok" || failure == "lost" || failure == "delete" || failure == "destructor") {
            int sock = media.Open(link, Local, Peer, 23000);
            Check(sock == fd && connected && fcntl(fd, F_GETFD) == FD_CLOEXEC, "socket ownership");
            Refused([&] { media.Open(link, Local, Peer, 23000); });
            close(sock);
            Check(changes == std::vector<Args>{route, rule}, "active policy");
            if (failure == "lost") ++index;
            if (failure == "delete") Check(!media.Close(), "silent cleanup failure");
            if (failure != "destructor") Check(media.Close() && media.Close(), "idempotent close");
        } else {
            Refused([&] { media.Open(link, Local, Peer, 23000); });
            Check(!connected, "failure reached peer");
        }
    }
    if (fd >= 0) Check(fcntl(fd, F_GETFD) == -1 && errno == EBADF, "descriptor leaked");
    Args delRoute = route, delRule = rule;
    delRoute[2] = delRule[2] = "del";
    std::vector<Args> expected;
    if (failure == "rule") expected = {route, delRoute};
    else if (failure == "delete") expected = {route, rule, delRoute, delRule};
    else if (failure == "lost") expected = {route, rule, delRule};
    else if (fd >= 0 && failure != "route") expected = {route, rule, delRule, delRoute};
    Check(changes == expected, "rollback order or scope");
}
} // namespace

int main() {
    for (auto failure : {"ok", "priority", "lookup busy", "table busy", "bind", "route", "rule",
                         "device", "source", "table", "missing", "multiple", "connect", "lost",
                         "delete", "destructor"})
        Exercise(failure);
    std::puts("PASS MT6293 RTP policy, descriptor lifetime and rollback");
}
