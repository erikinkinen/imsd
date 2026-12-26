// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <fcntl.h>
#include "../backend.hpp"
#include "mtk/bearer.hpp"
#include "mtk/link.hpp"

namespace imsd::mtk_soc {

bool SuspendRetention(const std::filesystem::path& sysfs);

// Keep the IMS network configuration tied to this single PDN.
class Session final : public imsd::Backend, public ManagedBearer {
public:
    explicit Session(std::function<bool()> stopping);
    void Start(bool gen93, bool transportOnly, int waitFd = -1, bool autoAttach = false);
    bool Healthy() const override;
    bool Maintain(std::stop_token stop, const std::function<bool()>& onLink) override;
    mm::Release Release(bool rediscover) noexcept;
    void VerifyIdle() const { bearer_.VerifyIdle(); }
    bool Interrupted(mm::Loss loss) const noexcept override { return bearer_.Interrupted(loss); }
    const std::vector<std::string>& Servers() const override { return bearer_.servers; }
    const std::string& ModemPath() const override { return bearer_.ModemPath(); }
    const std::string& ManagerOwner() const override { return bearer_.ManagerOwner(); }
    bool CardCurrent() const { return bearer_.CardCurrent(); }

    std::string Interface() const override { return Device; }
    int MediaPort() const override { return Media::Port; }
    ManagedBearer* Managed() override { return this; }
    bool RetainsBearerOnSuspend() const override { return retained_; }
    double AddressRenewal() const override { return network.RenewalAt(); }
    const std::string& Address() const override { return local; }
    Subscription Subscriber() const override;
    ProcResult ReadModem(const char* option) const override;
    std::optional<aka::Identity> ReadIsimIdentity(int, const aka::IsimApp&, const aka::Identity&,
        std::string&) const override { return std::nullopt; }
    std::optional<aka::AkaResult> Authenticate(int, const std::string&, std::span<const std::uint8_t> challenge,
        std::span<const std::uint8_t> token, std::string&) const override;
    std::optional<sms::SmsParameters> ReadSmsp() const override { return std::nullopt; }
    std::unique_ptr<MediaLaunch> PrepareMedia(const engine::MediaLeg& leg,
        const std::string& binary, const std::string& local, int port, const std::string& output,
        const std::atomic<bool>& stopping) override;
    bool CloseMedia() override { return mediaRoute_.Close(); }
    bool MediaPolicy() const override { return policy_; }

private:
    // Hold the lock through link rollback and Bearer.Delete even on exceptions.
    link::Fd runtime_{open("/run/imsd", O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC | O_RDONLY)};
    std::function<bool()> stopping_;
    Bearer bearer_;
    Media mediaRoute_;
    const bool policy_ = EnvOr("MT6293_RTP_POLICY", "0") == "1";

    Link network;
    std::string local;
    bool retained_ = false;
};

} // namespace imsd::mtk_soc
