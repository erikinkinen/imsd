// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <netinet/in.h>
#include <sys/socket.h>
#include "io.hpp"

namespace imsd::network {

namespace link {

using imsd::Fd;
using Clock = std::chrono::steady_clock;
using Args = std::vector<std::string>;
using Stopping = std::function<bool()>;

bool Unicast(const in6_addr& addr);
std::string Address(const in6_addr& addr);

struct Prefix {
    in6_addr network;
    std::uint32_t seconds;
};

std::optional<Prefix> PrefixFromRa(std::span<const std::uint8_t> data);
bool MatchesRa(msghdr& msg, const in6_addr& peer, const in6_addr& local, unsigned index);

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
        std::function<link::Prefix(const in6_addr&, unsigned, const link::Stopping&)> solicit;
        std::function<std::string(const std::string&)> read;
        std::function<void(const std::string&, const std::string&)> write;
    };

    Link(Profile profile, System ops);
    Link(const Link&) = delete;
    Link& operator=(const Link&) = delete;
    ~Link();

    const std::string& Device() const { return profile_.device; }
    bool Current() const;
    bool Usable() const;

    std::string Configure(const std::string& local, const std::vector<std::string>& servers,
                          const std::function<bool()>& stopping);
    bool Close() noexcept;

private:
    unsigned ReadNumber(const std::string& key) const;
    bool NoDefault() const;
    bool Empty() const;

    Profile profile_;
    System sys_;
    unsigned index_ = 0;
    std::vector<link::Args> undo_;
    std::vector<std::pair<std::string, std::string>> saved_;
    std::optional<link::Clock::time_point> expiry_;
};

} // namespace imsd::network
