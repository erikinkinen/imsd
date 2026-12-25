// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "../backend.hpp"

namespace imsd::qcom {

class Backend final : public imsd::Backend {
public:
    std::string Interface() const override;
    int MediaPort() const override;
    Subscription Subscriber() const override;
    ProcResult ReadModem(const char* option) const override;
    std::optional<aka::Identity> ReadIsimIdentity(int slot, const aka::IsimApp& app,
        const aka::Identity& derived, std::string& why) const override;
    std::optional<aka::AkaResult> Authenticate(int slot, const std::string& aid,
        std::span<const std::uint8_t> challenge, std::span<const std::uint8_t> token, std::string& why) const override;
    std::optional<sms::SmsParameters> ReadSmsp() const override;
    std::unique_ptr<MediaLaunch> PrepareMedia(const engine::MediaLeg& leg,
        const std::string& binary, const std::string& local, int port, const std::string& output,
        const std::atomic<bool>& stopping) override;
};

} // namespace imsd::qcom
