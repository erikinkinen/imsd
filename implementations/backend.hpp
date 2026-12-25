// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "process.hpp"

namespace imsd {

// Take one snapshot of the subscription before selecting an application.
// A backend that owns card selection internally leaves the applications empty.
struct Subscription {
    aka::SimInfo sim;
    std::optional<std::string> equipment;
    std::optional<aka::SimSelection> usim;
    std::optional<aka::IsimApp> isim;
};

struct MediaLaunch {
    virtual ~MediaLaunch() = default;
    std::vector<std::string> argv;
};

class Backend {
public:
    virtual ~Backend() = default;
    virtual std::string Interface() const = 0;
    virtual int MediaPort() const = 0;
    virtual Subscription Subscriber() const = 0;
    virtual ProcResult ReadModem(const char* option) const = 0;
    virtual std::optional<aka::Identity> ReadIsimIdentity(int slot, const aka::IsimApp& app,
        const aka::Identity& derived, std::string& why) const = 0;
    virtual std::optional<aka::AkaResult> Authenticate(int slot, const std::string& aid,
        std::span<const std::uint8_t> challenge, std::span<const std::uint8_t> token, std::string& why) const = 0;
    virtual std::optional<sms::SmsParameters> ReadSmsp() const = 0;
    virtual std::unique_ptr<MediaLaunch> PrepareMedia(const engine::MediaLeg& leg,
        const std::string& binary, const std::string& local, int port, const std::string& output,
        const std::atomic<bool>& stopping) = 0;
};

} // namespace imsd
