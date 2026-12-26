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
    int socket = -1;
    int policy = -1;
};

namespace mm { enum class Loss; }

// A managed session keeps its address, proxy list and selected modem
// valid for the lifetime of the engine. A preconfigured link has no owner here.
class ManagedBearer {
public:
    virtual ~ManagedBearer() = default;
    virtual const std::string& Address() const = 0;
    virtual const std::vector<std::string>& Servers() const = 0;
    virtual bool Healthy() const = 0;
    virtual bool Maintain(std::stop_token stop, const std::function<bool()>& onLink) = 0;
    virtual const std::string& ModemPath() const = 0;
    virtual const std::string& ManagerOwner() const = 0;
    virtual bool Interrupted(mm::Loss loss) const noexcept = 0;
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
    // A daemon-owned PDN is torn down at exit and has no warm state.
    virtual ManagedBearer* Managed() { return nullptr; }
    // A bearer that survives system sleep still needs its registration renewed.
    virtual bool RetainsBearerOnSuspend() const { return true; }
    // Same CLOCK_BOOTTIME seconds as the SIP deadlines. Zero for a static address.
    virtual double AddressRenewal() const { return 0; }
    virtual bool MediaPolicy() const { return false; }
    virtual bool CloseMedia() { return true; }
};

} // namespace imsd
