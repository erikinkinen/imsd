// SPDX-License-Identifier: GPL-3.0-only
// One LTE IMS bearer. The MediaTek SoC plugin owns the AT port and USIM.
#pragma once

#include "mtk/card.hpp"
#include "mm/discovery.hpp"
#include "mtk/platform.hpp"

namespace imsd::mtk_soc {

namespace mm = imsd::mm;

struct Runtime {
    std::string dir = "/run/imsd";
    std::string md1 = Platform::Controls;
    GDBusConnection* connection = nullptr;
};

// IPv6 configuration and ordered P-CSCF addresses from one connected bearer.
struct Handoff {
    std::string local;
    std::vector<std::string> servers;
};

bool DataConnected(const mm::Value& bearer);
Handoff ParseHandoff(const mm::Value& bearer, bool allowRoaming);

class Bearer : private Card {
    std::string path_;
    bool autoAttach_{};
    std::function<bool()> stopping_;
    Runtime files_;
    std::optional<management::Transport> transport_;

    // MM exports bearers separately from ObjectManager. Require GDBus's
    // empty node since GetAll can fail even on an exported object.
    bool BearerGone() const noexcept;
    bool RemovedWithModem() const noexcept;

    // MM slot numbers start at one. Current single-subscription plugins
    // can omit the slot inventory or publish zero for an unknown primary.
    // The pinned, unlocked SIM and the independent card probe remain required.
    void CheckSubscription(const mm::Value& modem) const;

    mm::Value Registered(bool imsConnected, bool* needsAttach = nullptr) const;

    // Before Connect the only active bearer can be a verified data
    // connection. Its presence must explain MM_MODEM_STATE_CONNECTED.
    mm::Value Idle(bool* needsAttach = nullptr, Paths* existing = nullptr) const;

    // Packet attachment is modem-wide. Never detach on teardown, change
    // the initial APN or replay an ambiguous request on a property burst.
    void Attach() const;

    void Discover(int waitFd);

    Handoff CurrentHandoff() const;

    void Activate();

public:
    std::string local;
    std::vector<std::string> servers;

    explicit Bearer(std::function<bool()> stopping, Runtime files = {})
        : stopping_(std::move(stopping)), files_(std::move(files)) {}
    Bearer(const Bearer&) = delete;
    Bearer& operator=(const Bearer&) = delete;
    ~Bearer() { Close(); }

    const std::string& ModemPath() const { return modem_; }
    const std::string& ManagerOwner() const { return owner_; }

    std::optional<aka::AkaResult> Authenticate(std::span<const std::uint8_t> challenge,
                                               std::span<const std::uint8_t> token) const;

    // The slot and modem path may outlive the subscriber. The unique
    // bus name and unlocked SIM object must still belong to this session.
    bool CardCurrent() const;

    mm::Subscriber Subscriber() const;

    void Connect(bool gen, bool transportOnly, int waitFd = -1, bool autoAttach = false);

    bool Healthy() const;

    void VerifyIdle() const;

    bool Interrupted(mm::Loss loss) const noexcept;

    bool Close() noexcept { return Release(false) == mm::Release::Clean; }

    mm::Release Release(bool rediscover) noexcept;
};

} // namespace imsd::mtk_soc
