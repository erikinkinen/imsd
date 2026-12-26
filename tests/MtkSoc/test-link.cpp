// SPDX-License-Identifier: GPL-3.0-only
// No interface, sysctl, route or clock in these tests belongs to the host.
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

namespace net = imsd::mtk_soc::link;
using imsd::mtk_soc::Link;
using Bytes = std::vector<std::uint8_t>;

void Check(bool ok, const char* message) {
    if (!ok) throw std::logic_error(message);
}

template<typename F>
void Refused(F action) {
    try { action(); }
    catch (const std::runtime_error&) { return; }
    throw std::logic_error("accepted an invalid link operation");
}

in6_addr Address(const char* text) {
    in6_addr addr{};
    Check(inet_pton(AF_INET6, text, &addr) == 1, "bad fixture");
    return addr;
}

void PrefixTests() {
    using namespace imsd::mtk_soc;
    Check(ValidAddress("2001:db8::1") && ValidAddress("fd10::2") && ValidAddress("fc00::1"), "unicast");
    for (const char* text : {"fe80::4", "::", "::1", "ff02::1", "2001:DB8::4", "::ffff:192.0.2.1",
                              "4000::", "2001:db8:0::4", "fd01::5%3"})
        Check(!ValidAddress(text), "noncanonical or disallowed peer");
    Check(!ValidAddress(std::string("2001:db8::1\0!", 13)), "embedded NUL");
    Check(ValidLinkLocal("fe80::4"), "modem IID");
    for (const char* text : {"fe80::", "fe80:1234::4", "fe80::4%1", "::4", "fe80::04"})
        Check(!ValidLinkLocal(text), "invalid modem IID");

    Bytes ra(16);
    ra[0] = 134;
    auto append = [&](const char* prefix, unsigned lifetime) {
        Bytes opt{3, 4, 64, 64, 0, 0, 0, 120, 0, 0, 0, static_cast<std::uint8_t>(lifetime), 0, 0, 0, 0};
        auto ip = Address(prefix);
        opt.insert(opt.end(), ip.s6_addr, ip.s6_addr + 16);
        ra.insert(ra.end(), opt.begin(), opt.end());
    };
    append("2001:db8:1::", 60);
    auto prefix = net::PrefixFromRa(ra);
    Check(prefix && prefix->seconds == 60 && net::Address(prefix->network) == "2001:db8:1::", "PIO");
    for (std::size_t n = 0; n < ra.size(); ++n)
        Check(!net::PrefixFromRa({ra.data(), n}), "truncated RA");
    for (auto [off, value] : std::vector<std::pair<int, int>>{
             {0, 133}, {1, 1}, {16, 5}, {17, 0}, {17, 3}, {17, 5}, {18, 65}, {19, 0}, {19, 192},
             {23, 0}, {27, 130}, {27, 0}, {32, 0xfe}, {32, 0xff}, {47, 1}}) {
        auto wrong = ra;
        wrong[off] = static_cast<std::uint8_t>(value);
        Check(!net::PrefixFromRa(wrong), "unsafe prefix");
    }
    auto withdrawn = ra;
    withdrawn[27] = 0;
    auto active = Address("2001:db8:1::"), other = Address("2001:db8:2::");
    Check(!net::PrefixFromRa(withdrawn) && !net::PrefixFromRa(withdrawn, &other), "unrelated withdrawal");
    auto zero = net::PrefixFromRa(withdrawn, &active);
    Check(zero && !zero->seconds, "active prefix withdrawn");
    auto contradictory = ra;
    contradictory.insert(contradictory.end(), withdrawn.begin() + 16, withdrawn.end());
    zero = net::PrefixFromRa(contradictory, &active);
    Check(zero && !zero->seconds, "duplicate cannot override withdrawal");
    contradictory.push_back(1);
    Check(!net::PrefixFromRa(contradictory, &active), "invalid trailing option even on withdrawal");
    append("2001:db8:1::", 30);
    prefix = net::PrefixFromRa(ra);
    Check(prefix && prefix->seconds == 30, "shortest preferred lifetime");
    append("2001:db8:2::", 20);
    Check(!net::PrefixFromRa(ra), "ambiguous prefix");
    withdrawn.insert(withdrawn.end(), ra.end() - 32, ra.end());
    zero = net::PrefixFromRa(withdrawn, &active);
    Check(zero && !zero->seconds, "withdrawal accompanied by a replacement prefix");
    ra.resize(48);
    ra.insert(ra.end(), 3, 0);
    Check(!net::PrefixFromRa(ra), "invalid trailing option");
}

void EnvelopeTests() {
    auto peer = Address("fe80::1"), local = Address("fe80::4");
    alignas(cmsghdr) unsigned char storage[CMSG_SPACE(sizeof(int)) + CMSG_SPACE(sizeof(in6_pktinfo))]{};
    msghdr msg{};
    msg.msg_control = storage;
    msg.msg_controllen = sizeof(storage);
    auto* a = CMSG_FIRSTHDR(&msg);
    a->cmsg_level = IPPROTO_IPV6;
    a->cmsg_type = IPV6_HOPLIMIT;
    a->cmsg_len = CMSG_LEN(sizeof(int));
    auto* b = CMSG_NXTHDR(&msg, a);
    b->cmsg_level = IPPROTO_IPV6;
    b->cmsg_type = IPV6_PKTINFO;
    b->cmsg_len = CMSG_LEN(sizeof(in6_pktinfo));
    auto check = [&](int hops, const char* dst, unsigned idx) {
        in6_pktinfo info{Address(dst), idx};
        std::memcpy(CMSG_DATA(a), &hops, sizeof(hops));
        std::memcpy(CMSG_DATA(b), &info, sizeof(info));
        return net::MatchesRa(msg, peer, local, 9);
    };
    Check(check(255, "ff02::1", 9) && check(255, "fe80::4", 9), "valid RA envelope");
    Check(!check(255, "ff02::2", 9) && !check(254, "ff02::1", 9) && !check(255, "ff02::1", 10),
          "wrong RA destination, hop count or interface");
    msg.msg_controllen = CMSG_SPACE(sizeof(int));
    Check(!check(255, "ff02::1", 9), "missing packet info");
    msg.msg_control = b;
    msg.msg_controllen = CMSG_SPACE(sizeof(in6_pktinfo));
    Check(!check(255, "fe80::4", 9), "missing hop limit");
    msg.msg_control = storage;
    msg.msg_controllen = sizeof(storage);
    msg.msg_flags = MSG_CTRUNC;
    Check(!check(255, "ff02::1", 9), "truncated RA controls");
    msg.msg_flags = 0;
    peer = Address("2001:db8::1");
    Check(!check(255, "ff02::1", 9), "off-link RA source");
}

const std::string local = "2001:db8::4";
const std::vector<std::string> proxies = {"2001:db8::2", "2001:db8::3"};

struct Fake {
    unsigned index = 9;
    net::Clock::time_point now{};
    std::map<std::string, std::string> files = {
        {"flags", "0x1090\n"}, {"ccmni_id", "7\n"}, {"accept_ra", "1\n"}, {"autoconf", "1\n"},
        {"router_solicitations", "3\n"}, {"addr_gen_mode", "0\n"}, {"disable_ipv6", "1\n"},
    };
    std::vector<net::Args> commands;
    int fail = -1;
    bool defaultRoute{}, addrBusy{}, failSolicit{}, failWrite{}, failFlush{}, failRemove{};
    unsigned writes{}, sent{}, lifetime{60};

    Link::System Ops() {
        return {
            .index = [&] { return index; },
            .ip = [&](const net::Args& args) -> std::string {
                if (args[2] == "show")
                    return (args[1] == "route" ? defaultRoute : addrBusy) ? "busy" : "";
                if (static_cast<int>(commands.size()) == fail) {
                    fail = -1;
                    throw std::runtime_error("injected command error");
                }
                if ((failFlush && args[2] == "flush") || (failRemove && args[2] == "del"))
                    throw std::runtime_error("injected cleanup error");
                commands.push_back(args);
                return {};
            },
            .now = [&] { return now; },
            .solicit = [&](const in6_addr& ll, unsigned idx, const net::Stopping& stop, const in6_addr*) {
                Check(net::Address(ll) == "fe80::4" && idx == index && !stop(), "solicitation source");
                ++sent;
                Check(files.at("addr_gen_mode") == "1\n" && files.at("accept_ra") == "0\n" &&
                      files.at("router_solicitations") == "0\n" && files.at("disable_ipv6") == "0\n" &&
                      files.at("autoconf") == "0\n", "kernel SLAAC disabled before solicitation");
                if (failSolicit) throw net::Timeout();
                return net::Prefix{Address("2001:db8::"), lifetime};
            },
            .read = [&](const std::string& path) { return files.at(path.substr(path.rfind('/') + 1)); },
            .write = [&](const std::string& path, const std::string& value) {
                ++writes;
                files.at(path.substr(path.rfind('/') + 1)) = value;
                if (failWrite && writes == 3) throw std::runtime_error("partial sysctl change");
            }
        };
    }
};

void LinkTests() {
    const auto original = Fake{}.files;
    auto running = [] { return false; };
    for (int failure = 0; failure <= 4; ++failure) {
        Fake network;
        Link link(network.Ops());
        network.fail = failure;
        Refused([&] { link.Configure("fe80::4", proxies, running); });
        Check(network.files == original && !link.Current(), "failed setup restored link");
        Check(network.commands.back() == net::Args{"-6", "addr", "flush", "dev", "ccmni-ims0",
                                                   "scope", "link", "proto", "3"}, "limited flush");
        Check(network.commands.size() == static_cast<unsigned>(2 * failure + 1), "only successful changes undone");
        for (int i = 0; i < failure; ++i) {
            auto expected = network.commands[i];
            if (i == 0) expected[4] = "down";
            else {
                expected[2] = "del";
                if (expected[1] == "addr") expected.resize(6);
            }
            Check(network.commands[2 * failure - 1 - i] == expected, "reverse cleanup order");
        }
    }
    for (int stage = 0; stage <= 7; ++stage) {
        Fake network;
        Link link(network.Ops());
        network.failSolicit = stage == 0;
        network.failWrite = stage == 1;
        network.defaultRoute = stage == 2;
        network.addrBusy = stage == 3;
        if (stage == 4) network.files["ccmni_id"] = "21";
        if (stage == 5) network.files["flags"] = "0x1091";
        auto saved = network.files;
        Refused([&] { link.Configure("fe80::4", stage == 6 ? std::vector{local} : proxies,
                                      [&] { return stage == 7 && network.sent; }); });
        Check(!link.Current() && network.files == saved, "restored after cancellation or invalid setup");
    }
    for (int stage = 0; stage <= 5; ++stage) {
        Fake network;
        Link link(network.Ops());
        Check(!link.Usable() && link.Configure("fe80::4", proxies, running) == local && link.Usable(), "SLAAC");
        Check(network.sent == 1 && network.commands.size() == 5, "one solicitation and two proxy routes");
        Check(network.commands[2] == net::Args{"-6", "addr", "add", local + "/128", "dev", "ccmni-ims0",
              "nodad", "valid_lft", "60", "preferred_lft", "60"}, "finite IPv6 lifetime");
        network.now += std::chrono::seconds(60);
        Check(!link.Usable(), "expired RA");
        if (stage == 1) network.index = 10;
        if (stage == 2) network.files["flags"] = "1";
        if (stage == 3) network.addrBusy = true;
        if (stage == 4) network.failFlush = true;
        if (stage == 5) network.failRemove = true;
        Check(link.Close() == (stage <= 1), "teardown result");
        if (stage == 1)
            Check(network.writes == 5 && network.commands.size() == 5, "replacement interface left alone");
        else {
            Check(network.files.at("addr_gen_mode") == "0\n" && network.writes == 10, "sysctls restored");
            if (stage == 2) Check(network.commands.back().back() == "down", "never flush a live interface");
        }
        auto calls = network.commands.size();
        Check(link.Close() && !link.Current() && network.commands.size() == calls, "idempotent teardown");
    }
    Fake network;
    {
        Link link(network.Ops());
        Check(link.Configure(local, proxies, running) == local, "static IPv6");
        Check(network.sent == 0 && network.writes == 1 && network.commands.size() == 4, "static coverage");
        Check(network.commands.back() == net::Args{"-6", "route", "add", proxies[1] + "/128",
              "dev", "ccmni-ims0", "src", local}, "P-CSCF source route");
    }
    Check(network.commands.size() == 8 && network.commands.back().back() == "down" &&
          network.files == original, "destructor restored static link");
}

void RenewalTests() {
    using namespace std::chrono_literals;
    using enum Link::Maintenance;
    auto running = [] { return false; };
    auto owned = [] { return true; };
    {
        Fake network;
        Link link(network.Ops());
        link.Configure(local, proxies, running);
        Check(link.RenewalAt() == 0, "static address has no alarm");
        network.now += 24h;
        Check(link.Maintain(running, owned) == Current && !network.sent && network.commands.size() == 4,
              "static address has no lease");
    }
    {
        Fake network;
        network.lifetime = 600;
        Link link(network.Ops());
        link.Configure("fe80::4", proxies, running);
        Check(link.RenewalAt() == 540, "lease schedules the alarm one minute before expiry");
        network.now += 539s;
        Check(link.Maintain(running, owned) == Current && network.sent == 1, "long lease");
        network.now += 1s;
        network.lifetime = 12;
        Check(link.Maintain(running, owned) == Renewed && network.commands.back().back() == "12",
              "apply reduced lifetime");
        Check(link.RenewalAt() == 546, "renewal advances the address alarm");
        network.now += 6s;
        network.failSolicit = true;
        Check(link.Maintain(running, owned) == Retry && link.Usable(), "retry shortened lease");
        Check(link.RenewalAt() == 549, "retry after three seconds");
        network.now += 6s;
        Check(!link.Usable() && link.Maintain(running, owned) == Lost && network.sent == 3,
              "silence cannot extend a shortened lease");
        Check(link.RenewalAt() == 0, "expired lease cancels the address alarm");
    }
    {
        Fake network;
        Link link(network.Ops());
        link.Configure("fe80::4", proxies, running);
        network.now += 29s;
        Check(link.Maintain(running, owned) == Current && network.sent == 1, "too early to renew");
        network.now += 1s;
        network.failSolicit = true;
        Check(link.Maintain(running, owned) == Retry && network.sent == 2, "lost RA keeps current lease");
        network.now += 2s;
        Check(link.Maintain(running, owned) == Current && network.sent == 2, "bounded retry");
        network.now += 1s;
        network.failSolicit = false;
        int visits = 0;
        Check(link.Maintain(running, [&] {
            if (++visits == 2) network.now += 1500ms;
            return true;
        }) == Renewed, "same prefix renewed");
        Check(visits == 3 && network.sent == 3 && network.commands.size() == 6 &&
              network.commands.back() == net::Args{"-6", "addr", "change", local + "/128", "dev",
                  "ccmni-ims0", "nodad", "valid_lft", "58", "preferred_lft", "58"},
              "charge verification time, keep all routes");
        network.now += 29s;
        Check(link.Usable() && link.Maintain(running, owned) == Renewed && network.sent == 4,
              "renewed past original expiry");
        network.now += 60s;
        Check(!link.Usable() && link.Maintain(running, owned) == Lost && network.sent == 4,
              "no resurrection after suspend past expiry");
        Check(link.Close() && network.commands.size() == 13, "one rollback after repeated renewals");
        Check(link.RenewalAt() == 0, "no address alarm after close");
    }
    for (std::string_view failure : {"owner", "address", "index", "mapping", "missing", "cancel",
                                     "expired", "late", "withdrawn", "changed", "default", "write", "after",
                                     "short", "silence", "cancelled timeout", "error"}) {
        Fake network;
        auto ops = network.Ops();
        bool valid = true, stop = false;
        auto solicit = ops.solicit;
        ops.solicit = [&](const in6_addr& ll, unsigned idx, const net::Stopping& cancelled,
                          const in6_addr* active) {
            auto prefix = solicit(ll, idx, cancelled, active);
            if (!active) return prefix;
            Check(net::Address(*active) == "2001:db8::", "watched prefix");
            if (failure == "address") valid = false;
            if (failure == "index") network.index++;
            if (failure == "mapping") network.files["ccmni_id"] = "8";
            if (failure == "missing") network.files["ccmni_id"] = "-1";
            if (failure == "cancel") stop = true;
            if (failure == "late") network.now += 30s;
            if (failure == "withdrawn") prefix.seconds = 0;
            if (failure == "changed") prefix.network = Address("2001:db8:1::");
            if (failure == "default") network.defaultRoute = true;
            if (failure == "write") network.fail = 5;
            if (failure == "short") prefix.seconds = 2;
            if (failure == "silence" || failure == "cancelled timeout") {
                if (failure == "silence") network.now += 30s;
                else stop = true;
                throw net::Timeout();
            }
            if (failure == "error") throw std::runtime_error("socket error");
            return prefix;
        };
        Link link(std::move(ops));
        link.Configure("fe80::4", proxies, running);
        if (failure == "owner") valid = false;
        network.now += failure == "expired" ? 60s : 30s;
        int checks = 0;
        bool expiredWhileChecking = false;
        Check(link.Maintain([&] { return stop; }, [&] {
            ++checks;
            if (failure == "short" && checks == 2) {
                network.now += 2s;
                expiredWhileChecking = !link.Usable();
            }
            return valid && (failure != "after" || checks != 3);
        }) == Lost && !link.Usable(), "reject stale or failed lease");
        if (failure == "short") Check(expiredWhileChecking, "expiry visible before verification returns");
        Check(network.sent == (failure == "owner" || failure == "expired" ? 1u : 2u), "no stale solicitation");
        Check(network.commands.size() == (failure == "after" ? 6u : 5u), "no unrelated link change");
        Check(link.Close(), "failed renewal cleanup");
        if (failure == "index" || failure == "mapping" || failure == "missing")
            Check(network.commands.size() == 5 && network.writes == 5, "replacement link untouched");
    }
}

} // namespace

int main() {
    PrefixTests();
    EnvelopeTests();
    LinkTests();
    RenewalTests();
    std::puts("PASS MT6293 IPv6 handoff, RA, SLAAC renewal, expiry and link rollback");
}
