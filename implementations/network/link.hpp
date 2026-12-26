// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <netinet/in.h>
#include <sys/socket.h>
#include "io.hpp"

namespace imsd::network {

namespace link {

using imsd::Fd;
using Args = std::vector<std::string>;
using Stopping = std::function<bool()>;

// IPv6 address lifetimes include time spent suspended.
struct Clock {
    using duration = std::chrono::nanoseconds;
    using rep = duration::rep;
    using period = duration::period;
    using time_point = std::chrono::time_point<Clock>;
    static constexpr bool is_steady = true;
    static time_point now();
};

bool Unicast(const in6_addr& addr);
std::string Address(const in6_addr& addr);

struct Prefix {
    in6_addr network;
    std::uint32_t seconds;
};

std::optional<Prefix> PrefixFromRa(std::span<const std::uint8_t> data,
                                   const in6_addr* active = nullptr);
bool MatchesRa(msghdr& msg, const in6_addr& peer, const in6_addr& local, unsigned index);

struct Timeout : std::runtime_error {
    Timeout() : std::runtime_error("IMS prefix unavailable") {}
};

} // namespace link

bool ValidAddress(const std::string& text);
bool ValidLinkLocal(const std::string& text);
std::string Ip(const link::Args& args);

// A dedicated IMS bearer may supply just the interface identifier. In that
// case solicit the prefix from the network and bind it to this link.
class Link {
public:
    struct Profile {
        std::string device;
        std::string mapping;
        unsigned mappingCount;
    };

    // The test backend substitutes all kernel operations, including the clock
    // and the interface identity used to guard teardown after a modem reset.
    struct System {
        std::function<unsigned()> index;
        std::function<std::string(const link::Args&)> ip = Ip;
        std::function<link::Clock::time_point()> now = link::Clock::now;
        std::function<link::Prefix(const in6_addr&, unsigned, const link::Stopping&,
                                   const in6_addr*)> solicit;
        std::function<std::string(const std::string&)> read;
        std::function<void(const std::string&, const std::string&)> write;
    };

    Link(Profile profile, System ops);
    Link(const Link&) = delete;
    Link& operator=(const Link&) = delete;
    ~Link();

    const std::string& Device() const { return profile_.device; }
    bool Current() const noexcept;
    bool Usable() const noexcept;
    double RenewalAt() const noexcept;

    enum class Maintenance { Current, Renewed, Retry, Lost };

    // Only the registration monitor renews. Media setup reads the deadline
    // concurrently and must never wait for ModemManager or the router.
    Maintenance Maintain(const link::Stopping& stopping, const std::function<bool()>& owned) noexcept;

    std::string Configure(const std::string& local, const std::vector<std::string>& servers,
                          const std::function<bool()>& stopping);
    bool Close() noexcept;

private:
    void Lease(link::Clock::time_point received, std::uint32_t seconds);
    unsigned ReadNumber(const std::string& key) const;
    bool NoDefault() const;
    bool Empty() const;

    Profile profile_;
    System sys_;
    unsigned index_ = 0, mapping_ = 0;
    in6_addr local_{}, prefix_{};
    std::string address_;
    std::vector<link::Args> undo_;
    std::vector<std::pair<std::string, std::string>> saved_;
    std::atomic<link::Clock::time_point> renew_{link::Clock::time_point::max()};
    std::atomic<link::Clock::time_point> expiry_{link::Clock::time_point::max()};
};

} // namespace imsd::network
