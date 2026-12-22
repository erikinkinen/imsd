// SPDX-License-Identifier: GPL-3.0-only
// One LTE IMS bearer. The MediaTek SoC plugin owns the AT port and USIM.
#pragma once

#include "mm/bearer.hpp"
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

Handoff ParseHandoff(const std::string& data, const mm::Value& bearer, bool allowRoaming);
std::string ReadHandoff(const std::string& path);

class Bearer : private mm::Client {
    std::string path_;
    std::function<bool()> stopping_, probeCard_;
    Runtime files_;

    void RegisteredLTE(int state) const;

    void Idle() const;

    Handoff CurrentHandoff() const;

    void Activate(bool gen);

public:
    std::string local;
    std::vector<std::string> servers;

    Bearer(std::function<bool()> stopping, std::function<bool()> probeCard,
           Runtime files = {})
        : stopping_(std::move(stopping)), probeCard_(std::move(probeCard)), files_(std::move(files)) {}
    Bearer(const Bearer&) = delete;
    Bearer& operator=(const Bearer&) = delete;
    ~Bearer() { Close(); }

    void Connect(bool gen, bool transportOnly);

    bool Healthy() const;

    void VerifyIdle() const;

    bool Close() noexcept;
};

} // namespace imsd::mtk_soc
