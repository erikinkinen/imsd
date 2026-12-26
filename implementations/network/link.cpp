// SPDX-License-Identifier: GPL-3.0-only
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

import std;

#include "network/link.hpp"

namespace imsd::network {

namespace link {

static void Require(bool ok) {
    if (!ok) throw std::runtime_error("IMS link setup failed");
}

Clock::time_point Clock::now() {
    timespec ts{};
    Require(clock_gettime(CLOCK_BOOTTIME, &ts) == 0);
    return time_point(std::chrono::seconds(ts.tv_sec) + duration(ts.tv_nsec));
}

bool Unicast(const in6_addr& addr) {
    // Limit endpoints to 2000::/3 and fc00::/7, including after SLAAC.
    return (addr.s6_addr[0] & 0xe0) == 0x20 || (addr.s6_addr[0] & 0xfe) == 0xfc;
}

std::string Address(const in6_addr& addr) {
    char text[INET6_ADDRSTRLEN];
    Require(inet_ntop(AF_INET6, &addr, text, sizeof(text)) != nullptr);
    return text;
}

} // namespace link

bool ValidAddress(const std::string& text) {
    in6_addr addr{};
    return inet_pton(AF_INET6, text.c_str(), &addr) == 1 && link::Unicast(addr) &&
           link::Address(addr) == text;
}

bool ValidLinkLocal(const std::string& text) {
    in6_addr addr{};
    constexpr unsigned char prefix[8] = {0xfe, 0x80};
    return inet_pton(AF_INET6, text.c_str(), &addr) == 1 &&
           !std::memcmp(addr.s6_addr, prefix, 8) &&
           std::memcmp(addr.s6_addr + 8, &in6addr_any, 8) && link::Address(addr) == text;
}

// Keep the deadline even if ip hangs after closing stdout. Do not copy
// network addresses from its diagnostics or argument list into the journal.
std::string Ip(const link::Args& args) {
    using namespace link;
    std::vector<char*> argv{const_cast<char*>("ip")};
    for (const auto& arg : args) {
        Require(arg.find('\0') == std::string::npos);
        argv.push_back(const_cast<char*>(arg.c_str()));
    }
    argv.push_back(nullptr);

    int pipefd[2];
    Require(pipe2(pipefd, O_CLOEXEC) == 0);
    Fd input(pipefd[0]), output(pipefd[1]);
    Require(input.fd > STDERR_FILENO && output.fd > STDERR_FILENO);
    posix_spawn_file_actions_t actions;
    Require(posix_spawn_file_actions_init(&actions) == 0);
    pid_t pid{};
    bool launched =
        posix_spawn_file_actions_adddup2(&actions, output.fd, STDOUT_FILENO) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0) == 0 &&
        posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0) == 0 &&
        posix_spawnp(&pid, "ip", &actions, nullptr, argv.data(), environ) == 0;
    posix_spawn_file_actions_destroy(&actions);
    Require(launched);
    close(output.fd);
    output.fd = -1;
    struct Reap {
        pid_t pid;
        ~Reap() {
            if (pid > 0) {
                kill(pid, SIGKILL);
                while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
            }
        }
    } child{pid};
    auto deadline = Clock::now() + std::chrono::seconds(5);
    std::string result;
    pollfd p{input.fd, POLLIN, 0};
    for (;;) {
        auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - Clock::now());
        Require(remaining.count() > 0);
        if (p.fd < 0) {
            int status = 0;
            pid_t r = waitpid(pid, &status, WNOHANG);
            if (r == pid) {
                child.pid = -1;
                Require(WIFEXITED(status) && WEXITSTATUS(status) == 0);
                return result;
            }
            if (r < 0 && errno == ECHILD) child.pid = -1;
            Require(r == 0 || errno == EINTR);
            poll(nullptr, 0, 5);
            continue;
        }
        int r = poll(&p, 1, static_cast<int>(remaining.count()));
        if (r < 0 && errno == EINTR) continue;
        Require(r > 0 && (p.revents & (POLLIN | POLLHUP)));
        char buf[4096];
        ssize_t n = read(p.fd, buf, sizeof(buf));
        if (n < 0 && errno == EINTR) continue;
        Require(n >= 0 && result.size() + n <= 1024 * 1024);
        if (!n) p.fd = -1;
        else result.append(buf, static_cast<std::size_t>(n));
    }
}

namespace link {

std::optional<Prefix> PrefixFromRa(std::span<const std::uint8_t> data,
                                   const in6_addr* active) {
    if (data.size() < 16 || data[0] != 134 || data[1] != 0) return {};
    std::optional<Prefix> prefix;
    bool withdrawn = false, ambiguous = false;
    data = data.subspan(16);
    while (!data.empty()) {
        if (data.size() < 2) return {};
        std::size_t size = data[1] * 8;
        if (size == 0 || size > data.size()) return {};
        auto option = data.first(size);
        data = data.subspan(size);
        if (option[0] != 3) continue;
        if (size != 32) return {};
        // Off-link autonomous /64 only. Repeated advertisements of the
        // same prefix must not extend the shortest preferred lifetime.
        if (option[2] != 64 || (option[3] & 0xc0) != 0x40) continue;
        std::uint32_t valid, preferred;
        std::memcpy(&valid, option.data() + 4, 4);
        std::memcpy(&preferred, option.data() + 8, 4);
        valid = ntohl(valid);
        preferred = ntohl(preferred);
        in6_addr network;
        std::memcpy(&network, option.data() + 16, sizeof(network));
        if (preferred > valid || !Unicast(network) ||
            std::memcmp(network.s6_addr + 8, &in6addr_any, 8)) continue;
        // A zero preferred lifetime for our current /64 withdraws it.
        if (!preferred) {
            if (active && IN6_ARE_ADDR_EQUAL(active, &network)) withdrawn = true;
            continue;
        }
        if (prefix) {
            if (!IN6_ARE_ADDR_EQUAL(&prefix->network, &network)) ambiguous = true;
            prefix->seconds = std::min(prefix->seconds, preferred);
        } else prefix = Prefix{network, preferred};
    }
    if (withdrawn) return Prefix{*active, 0};
    if (ambiguous) return {};
    return prefix;
}

bool MatchesRa(msghdr& msg, const in6_addr& peer, const in6_addr& local, unsigned index) {
    if (msg.msg_flags || !IN6_IS_ADDR_LINKLOCAL(&peer)) return false;
    int hops = 0;
    in6_pktinfo packet{};
    for (auto* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
        if (c->cmsg_level != IPPROTO_IPV6) continue;
        if (c->cmsg_type == IPV6_HOPLIMIT && c->cmsg_len == CMSG_LEN(sizeof(hops)))
            std::memcpy(&hops, CMSG_DATA(c), sizeof(hops));
        if (c->cmsg_type == IPV6_PKTINFO && c->cmsg_len == CMSG_LEN(sizeof(packet)))
            std::memcpy(&packet, CMSG_DATA(c), sizeof(packet));
    }
    in6_addr allNodes{};
    inet_pton(AF_INET6, "ff02::1", &allNodes);
    return hops == 255 && packet.ipi6_ifindex == index &&
        (IN6_ARE_ADDR_EQUAL(&packet.ipi6_addr, &local) || IN6_ARE_ADDR_EQUAL(&packet.ipi6_addr, &allNodes));
}

static Prefix Solicit(const std::string& device, const in6_addr& local, unsigned index,
                      const Stopping& stopping, const in6_addr* active) {
    Fd rx(socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6));
    Fd tx(socket(AF_INET6, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_ICMPV6));
    for (int fd : {rx.fd, tx.fd})
        Require(setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, device.c_str(), device.size() + 1) == 0);
    int one = 1, hops = 255;
    Require(setsockopt(rx.fd, IPPROTO_IPV6, IPV6_RECVHOPLIMIT, &one, sizeof(one)) == 0);
    Require(setsockopt(rx.fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof(one)) == 0);
    Require(setsockopt(tx.fd, IPPROTO_IPV6, IPV6_MULTICAST_IF, &index, sizeof(index)) == 0);
    Require(setsockopt(tx.fd, IPPROTO_IPV6, IPV6_MULTICAST_HOPS, &hops, sizeof(hops)) == 0);
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_scope_id = index;
    addr.sin6_addr = local;
    Require(bind(tx.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    inet_pton(AF_INET6, "ff02::2", &addr.sin6_addr);
    constexpr unsigned char solicitation[8] = {133};
    Require(!stopping() && sendto(tx.fd, solicitation, sizeof(solicitation), MSG_DONTWAIT,
            reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == sizeof(solicitation));
    auto deadline = Clock::now() + std::chrono::seconds(9);
    while (!stopping() && Clock::now() < deadline) {
        pollfd p{rx.fd, POLLIN, 0};
        int r = poll(&p, 1, 200);
        if (!r || (r < 0 && errno == EINTR)) continue;
        Require(r > 0 && (p.revents & POLLIN));
        std::uint8_t data[2048];
        alignas(cmsghdr) unsigned char control[512];
        sockaddr_in6 peer{};
        iovec iov{data, sizeof(data)};
        msghdr msg{};
        msg.msg_name = &peer;
        msg.msg_namelen = sizeof(peer);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control;
        msg.msg_controllen = sizeof(control);
        auto n = recvmsg(rx.fd, &msg, MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        Require(n >= 0);
        if (msg.msg_namelen != sizeof(peer) || peer.sin6_family != AF_INET6 ||
            !MatchesRa(msg, peer.sin6_addr, local, index)) continue;
        auto prefix = PrefixFromRa({data, static_cast<std::size_t>(n)}, active);
        // A poll can span suspend. A reply still queued on wake may be stale.
        if (prefix && Clock::now() < deadline) return *prefix;
    }
    throw Timeout();
}

static std::string ReadFile(const std::string& path) {
    Fd fd(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW));
    char buf[64];
    ssize_t n = ::read(fd.fd, buf, sizeof(buf));
    Require(n > 0 && n < static_cast<ssize_t>(sizeof(buf)));
    return std::string(buf, static_cast<std::size_t>(n));
}

static void WriteFile(const std::string& path, const std::string& value) {
    Fd fd(open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
    Require(::write(fd.fd, value.data(), value.size()) == static_cast<ssize_t>(value.size()));
}

} // namespace link

Link::Link(Profile profile, System ops) : profile_(std::move(profile)), sys_(std::move(ops)) {
    if (!sys_.index) sys_.index = [this] { return if_nametoindex(Device().c_str()); };
    if (!sys_.read) sys_.read = link::ReadFile;
    if (!sys_.write) sys_.write = link::WriteFile;
    if (!sys_.solicit) {
        sys_.solicit = [this](const in6_addr& local, unsigned index, const link::Stopping& stopping,
                              const in6_addr* active) {
            return link::Solicit(Device(), local, index, stopping, active);
        };
    }
}

Link::~Link() { Close(); }

bool Link::Current() const noexcept {
    try {
        return index_ && index_ == sys_.index() && ReadNumber(profile_.mapping) == mapping_ &&
               index_ == sys_.index();
    } catch (...) { return false; }
}

bool Link::Usable() const noexcept {
    try { return Current() && sys_.now() < expiry_.load(); }
    catch (...) { return false; }
}

// The SIP engine reads the boot-clock deadline. Only the monitor owns
// the address and may start a solicitation or extend its lifetime.
double Link::RenewalAt() const noexcept {
    auto at = renew_.load();
    if (at == link::Clock::time_point::max()) return 0;
    return std::chrono::duration<double>(at.time_since_epoch()).count();
}

Link::Maintenance Link::Maintain(const link::Stopping& stopping, const std::function<bool()>& owned) noexcept {
    auto current = [&] { return !stopping() && Usable(); };
    auto verify = [&] { link::Require(current() && owned() && current()); };
    try {
        verify();
        if (sys_.now() < renew_.load()) return Maintenance::Current;
        link::Prefix prefix;
        try {
            prefix = sys_.solicit(local_, index_, [&] { return !current(); }, &prefix_);
        } catch (const link::Timeout&) {
            verify();
            // Retain only the unexpired lease. Never extend it on silence.
            renew_ = std::min(expiry_.load(), sys_.now() + std::chrono::seconds(3));
            return Maintenance::Retry;
        }
        auto received = sys_.now();
        link::Require(prefix.seconds && IN6_ARE_ADDR_EQUAL(&prefix.network, &prefix_));
        // A shorter lease already limits media setup, even if checking
        // ownership takes the rest of the advertised lifetime.
        auto deadline = received + std::chrono::seconds(prefix.seconds);
        expiry_.store(std::min(expiry_.load(), deadline));
        link::Require(current() && NoDefault());
        verify();
        // The checks above can block on iproute2 and the system bus.
        // Charge the elapsed time against the new preferred lifetime.
        auto updated = sys_.now();
        auto left = std::chrono::floor<std::chrono::seconds>(deadline - updated);
        link::Require(left.count() > 0);
        auto seconds = std::to_string(left.count());
        expiry_.store(std::min(expiry_.load(), updated + left));
        sys_.ip({"-6", "addr", "change", address_ + "/128", "dev", Device(), "nodad",
                 "valid_lft", seconds, "preferred_lft", seconds});
        verify();
        Lease(updated, static_cast<std::uint32_t>(left.count()));
        link::Require(current());
        return Maintenance::Renewed;
    } catch (...) {
        expiry_.store(link::Clock::time_point::min());
        renew_ = link::Clock::time_point::max();
        return Maintenance::Lost;
    }
}

std::string Link::Configure(const std::string& local, const std::vector<std::string>& servers,
                            const std::function<bool()>& stopping) {
    using link::Require;
    bool slaac = ValidLinkLocal(local);
    Require(index_ == 0 && !stopping() && (slaac || ValidAddress(local)));
    Require(servers.size() == 1 || (servers.size() == 2 && servers.front() != servers.back()));
    for (const auto& server : servers) Require(ValidAddress(server) && server != local);
    saved_.reserve(5);
    undo_.reserve(5);
    index_ = sys_.index();
    try {
        mapping_ = ReadNumber(profile_.mapping);
        Require(Current() && mapping_ < profile_.mappingCount && !(ReadNumber("flags") & IFF_UP));
        Require(NoDefault() && Empty());
        auto ready = [&] { Require(!stopping() && Usable()); };
        auto setting = [&](const char* key, const char* value) {
            ready();
            std::string path = std::string("/proc/sys/net/ipv6/conf/") + Device() + "/" + key;
            saved_.emplace_back(path, sys_.read(path));
            ready();
            sys_.write(path, value);
        };
        setting("accept_ra", "0\n");
        if (slaac) {
            setting("autoconf", "0\n");
            setting("router_solicitations", "0\n");
            setting("addr_gen_mode", "1\n");
            setting("disable_ipv6", "0\n");
        }
        auto apply = [&](const link::Args& args, link::Args undo) {
            ready();
            sys_.ip(args);
            undo_.push_back(std::move(undo));
        };
        apply({"link", "set", "dev", Device(), "up"}, {"link", "set", "dev", Device(), "down"});
        std::string address = local;
        if (slaac) {
            apply({"-6", "addr", "add", local + "/64", "dev", Device(), "nodad"},
                  {"-6", "addr", "del", local + "/64", "dev", Device()});
            inet_pton(AF_INET6, local.c_str(), &local_);
            auto prefix = sys_.solicit(local_, index_, [&] { return stopping() || !Current(); }, nullptr);
            Require(prefix.seconds != 0);
            Lease(sys_.now(), prefix.seconds);
            ready();
            prefix_ = prefix.network;
            std::memcpy(prefix.network.s6_addr + 8, local_.s6_addr + 8, 8);
            address = link::Address(prefix.network);
            Require(ValidAddress(address) && std::find(servers.begin(), servers.end(), address) == servers.end());
            address_ = address;
            auto seconds = std::to_string(prefix.seconds);
            apply({"-6", "addr", "add", address + "/128", "dev", Device(), "nodad",
                   "valid_lft", seconds, "preferred_lft", seconds},
                  {"-6", "addr", "del", address + "/128", "dev", Device()});
        } else {
            apply({"-6", "addr", "add", address + "/128", "dev", Device(), "nodad"},
                  {"-6", "addr", "del", address + "/128", "dev", Device()});
        }
        for (const auto& server : servers)
            apply({"-6", "route", "add", server + "/128", "dev", Device(), "src", address},
                  {"-6", "route", "del", server + "/128", "dev", Device(), "src", address});
        Require(NoDefault());
        ready();
        return address;
    } catch (...) {
        if (!Close()) throw std::runtime_error("IMS link rollback failed");
        throw;
    }
}

bool Link::Close() noexcept {
    bool clean = true;
    auto attempt = [&](auto fn) {
        try { if (Current()) fn(); }
        catch (...) { clean = false; }
    };
    while (!undo_.empty()) {
        attempt([&] { sys_.ip(undo_.back()); });
        undo_.pop_back();
    }
    bool restoreGeneration = false;
    while (!saved_.empty()) {
        auto& [path, value] = saved_.back();
        if (path.ends_with("/addr_gen_mode")) restoreGeneration = true;
        attempt([&] { sys_.write(path, value); });
        saved_.pop_back();
    }
    // Restoring addr_gen_mode can synthesize a fresh link-local address
    // on a down RAWIP link. Only remove IFAPROT_KERNEL_LL on the same
    // interface that we found empty at bring-up.
    if (restoreGeneration) attempt([&] {
        link::Require(!(ReadNumber("flags") & IFF_UP) && Current());
        sys_.ip({"-6", "addr", "flush", "dev", Device(), "scope", "link", "proto", "3"});
        link::Require(!Current() || Empty());
    });
    index_ = 0;
    expiry_.store(link::Clock::time_point::max());
    renew_ = link::Clock::time_point::max();
    address_.clear();
    return clean;
}

void Link::Lease(link::Clock::time_point received, std::uint32_t seconds) {
    auto lifetime = std::chrono::seconds(seconds);
    expiry_.store(received + lifetime);
    renew_ = received + lifetime - std::min(lifetime / 2, std::chrono::seconds(60));
}

unsigned Link::ReadNumber(const std::string& key) const {
    std::string text = sys_.read(std::string("/sys/class/net/") + Device() + "/" + key);
    std::string_view value(text);
    if (value.ends_with('\n')) value.remove_suffix(1);
    bool hex = value.starts_with("0x");
    if (hex) value.remove_prefix(2);
    unsigned result{};
    auto end = value.data() + value.size();
    auto parsed = std::from_chars(value.data(), end, result, hex ? 16 : 10);
    link::Require(parsed.ec == std::errc{} && parsed.ptr == end);
    return result;
}

bool Link::NoDefault() const {
    return sys_.ip({"-6", "route", "show", "default", "dev", Device()}).empty();
}

bool Link::Empty() const { return sys_.ip({"-6", "addr", "show", "dev", Device()}).empty(); }

} // namespace imsd::network
