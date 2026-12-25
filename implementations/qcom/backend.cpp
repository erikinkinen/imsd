// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

import std;
import Imsd;

#include "qcom/backend.hpp"
#include "qcom/card.hpp"
#include "mm/subscriber.hpp"

namespace imsd::qcom {

std::string Backend::Interface() const { return EnvOr("DEV", "qmapmux0.0"); }
int Backend::MediaPort() const { return std::atoi(EnvOr("RTP_PORT", "50004").c_str()); }

Subscription Backend::Subscriber() const {
    auto status = RunCapture({"qmicli", "-d", "qrtr://0", "--uim-get-card-status"});
    auto usim = aka::ParseCardStatus(status.out);
    if (!usim) throw std::runtime_error("no ready USIM found");
    auto sub = mm::PrimarySubscription();
    sub.usim = usim;
    if (EnvOr("ISIM", "1") != "0") sub.isim = aka::ParseIsimApp(status.out, usim->slot);
    return sub;
}

ProcResult Backend::ReadModem(const char* option) const {
    return RunCapture({"mmcli", "-m", "any", option});
}

std::optional<aka::Identity> Backend::ReadIsimIdentity(int slot, const aka::IsimApp& app,
    const aka::Identity& derived, std::string& why) const {
    return card::ReadIsimIdentity(slot, app, derived, why);
}

std::optional<aka::AkaResult> Backend::Authenticate(int slot, const std::string& aid,
    std::span<const std::uint8_t> challenge, std::span<const std::uint8_t> token, std::string& why) const {
    return card::Authenticate(slot, aid, challenge, token, why);
}

std::optional<sms::SmsParameters> Backend::ReadSmsp() const { return card::ReadSmsp(); }

std::unique_ptr<MediaLaunch> Backend::PrepareMedia(const engine::MediaLeg& leg,
    const std::string& binary, const std::string& local, int port, const std::string& output,
    const std::atomic<bool>&) {
    auto result = std::make_unique<MediaLaunch>();
    if (leg.remoteIp.contains(':')) RunCmd({"ip", "-6", "route", "replace", leg.remoteIp, "dev", Interface()});
    else RunCmd({"ip", "route", "replace", leg.remoteIp, "dev", Interface()});
    result->argv = {binary, local, std::to_string(port), leg.remoteIp, std::to_string(leg.remotePort),
                    std::to_string(leg.payloadType), "86400", output};
    return result;
}

} // namespace imsd::qcom
