// SPDX-License-Identifier: GPL-3.0-only
// One LTE IMS bearer. The MediaTek SoC plugin owns the AT port and USIM.
#pragma once

#include "mm/bearer.hpp"
#include "mm/discovery.hpp"
#include "mtk/platform.hpp"

namespace imsd::mtk_soc {

namespace mm = imsd::mm;

struct Runtime {
    std::string dir = "/run/imsd";
    std::string handoff = Platform::HandoffFile;
    std::string md1 = Platform::Controls;
    GDBusConnection* connection = nullptr;
};

// The plugin supplies the P-CSCF list separately. Treat that file as valid
// only while this exact connected bearer corroborates its address and link.
struct Handoff {
    std::string local;
    std::vector<std::string> servers;
};

bool DataConnected(const mm::Value& bearer);
Handoff ParseHandoff(const std::string& data, const mm::Value& bearer, bool allowRoaming);
std::string ReadHandoff(const std::string& path);

class Bearer : private mm::Client {
    std::string path_, sim_;
    unsigned peer_{};
    bool autoAttach_{};
    std::function<bool()> stopping_, probeCard_;
    Runtime files_;
    std::optional<management::Transport> transport_;

    bool HandoffGone() const noexcept;

    // Radio power-off can unexport the modem during release without
    // changing the manager's unique name. MM exports bearers separately
    // from ObjectManager. Require GDBus's empty node for the old path,
    // since GetAll can return UnknownMethod even on an exported object.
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

    Bearer(std::function<bool()> stopping, std::function<bool()> probeCard,
           Runtime files = {})
        : stopping_(std::move(stopping)), probeCard_(std::move(probeCard)), files_(std::move(files)) {}
    Bearer(const Bearer&) = delete;
    Bearer& operator=(const Bearer&) = delete;
    ~Bearer() { Close(); }

    const std::string& ModemPath() const { return modem_; }
    const std::string& ManagerOwner() const { return owner_; }

    unsigned CardPeer() const { return peer_; }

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
