// SPDX-License-Identifier: GPL-3.0-only
// Fake iproute2 and a harmless close-on-exec fd. No interfaces or routes
// are needed to exercise partial failure and interface replacement.
#include <arpa/inet.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <string.h>
#include <net/if.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
import std;
#include "mtk/policy.hpp"
#include "mtk/link.hpp"

namespace {
using imsd::mtk_soc::Link;
using imsd::mtk_soc::Media;
using imsd::mtk_soc::link::Args;
using imsd::mtk_soc::link::Address;
constexpr char Local[] = "2001:db8:1::1";
constexpr char Peer[] = "2001:db8:2::1";
constexpr char ExpandedPeer[] = "2001:0DB8:0002:0000:0000:0000:0000:0001";

void Check(bool ok, const char* message) {
    if (!ok) throw std::logic_error(message);
}

template<typename F>
void Refused(F action) {
    try { action(); }
    catch (const std::runtime_error&) { return; }
    throw std::logic_error("accepted an invalid RTP setup");
}

// Exercise the real AF_UNIX handshake in a private directory. No listener
// is needed on the system path and no datagrams leave the process.
void Firewall() {
    using imsd::mtk_soc::RtpPolicy;
    using imsd::mtk_soc::link::Fd;
    char dir[] = "/tmp/imsd-rtp-XXXXXX";
    Check(mkdtemp(dir) != nullptr, "tempdir");
    const std::string path = std::string(dir) + "/gate";
    auto request = [&](RtpPolicy& gate) {
        return gate.Request(Local, 50004, Media::SdpPeer(ExpandedPeer), 23000, path.c_str());
    };
    RtpPolicy missing;
    Check(!request(missing), "absent listener");
    Fd server(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    Check(bind(server.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0 &&
          listen(server.fd, 1) == 0, "listen");
    RtpPolicy unsafe;
    Check(chmod(path.c_str(), 0644) == 0 && !request(unsafe), "public listener");
    Check(chmod(path.c_str(), 0600) == 0, "private listener");
    int pair[2];
    Check(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0, "stream");
    Fd a(pair[0]), b(pair[1]);
    Check(!unsafe.Adopt(a.fd) && !unsafe.Adopt(-1), "wrong policy descriptor");
    auto readable = [](int fd) {
        pollfd p{fd, POLLIN, 0};
        return poll(&p, 1, 4500) > 0;
    };
    for (std::string reply : {"OK", "NO", "OK\n", "O", "", "timeout"}) {
        std::jthread broker([&] {
            Check(readable(server.fd), "request timeout");
            Fd client(accept4(server.fd, nullptr, nullptr, SOCK_CLOEXEC));
            auto receive = [&]() {
                char data[256];
                Check(readable(client.fd), "read timeout");
                auto n = recv(client.fd, data, sizeof(data), MSG_TRUNC);
                Check(n >= 0 && n < 256, "packet size");
                return std::string(data, n);
            };
            Check(receive() == "OPEN 2001:db8:1::1 50004 2001:db8:2::1 23000", "flow scope");
            if (reply == "timeout") {
                Check(receive().empty(), "missing timeout cleanup");
                return;
            }
            if (reply.empty()) return;
            Check(send(client.fd, reply.data(), reply.size(), MSG_NOSIGNAL) == ssize_t(reply.size()), "reply");
            if (reply == "OK") {
                Check(receive() == "RTP AMR-WB 102 101 100 99", "counter format");
                return;
            }
            Check(receive().empty(), "traffic after refusal");
        });
        RtpPolicy gate;
        const auto start = std::chrono::steady_clock::now();
        Check(request(gate) == (reply == "OK"), "unexpected authorization decision");
        if (reply == "timeout")
            Check(std::chrono::steady_clock::now() - start >= std::chrono::seconds(3), "early timeout");
        if (reply != "OK") continue;
        Check(fcntl(gate.Fd(), F_GETFD) == FD_CLOEXEC, "parent cloexec");
        RtpPolicy worker;
        Check(worker.Adopt(dup(gate.Fd())) && fcntl(worker.Fd(), F_GETFD) == FD_CLOEXEC, "worker cloexec");
        Check(worker.Report("AMR-WB", 102, 101, 100, 99), "report");
        broker.join();
        Check(!worker.Alive() && !worker.Report("AMR-WB", 103, 102, 101, 100), "revoked flow");
    }
    Check(unlink(path.c_str()) == 0 && rmdir(dir) == 0, "cleanup");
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
        Refused([&] { media.Open(link, Local, Media::SdpPeer("2001:DB8:1::01"), 23000); });
        Check(changes.empty() && fd == -1, "invalid endpoint modified link");

        if (failure == "ok" || failure == "lost" || failure == "delete" || failure == "destructor") {
            int sock = media.Open(link, Local, Media::SdpPeer(ExpandedPeer), 23000);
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
    Check(Media::SdpPeer(ExpandedPeer) == Peer, "expanded IPv6 peer");
    for (const char* bad : {"::1", "::", "fe80::1", "ff02::1", "192.0.2.1", "2001:db8::1%1", "[2001:db8::1]"})
        Refused([&] { Media::SdpPeer(bad); });
    Refused([] { Media::SdpPeer(std::string(Peer) + '\0' + "tail"); });
    Firewall();
    for (auto failure : {"ok", "priority", "lookup busy", "table busy", "bind", "route", "rule",
                         "device", "source", "table", "missing", "multiple", "connect", "lost",
                         "delete", "destructor"})
        Exercise(failure);
    std::puts("PASS MT6293 RTP policy, descriptor lifetime and rollback");
}
