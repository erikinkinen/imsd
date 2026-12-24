// SPDX-License-Identifier: GPL-3.0-only

#include <gio/gio.h>
#include <glib-unix.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

import std;
import Imsd;

#include "mtk/backend.hpp"
#include "mtk/card.hpp"
#include "mm/subscriber.hpp"
#include "mtk/policy.hpp"

namespace imsd::mtk_soc {

Session::Session(std::function<bool()> stopping)
    : stopping_(std::move(stopping)), bearer_(stopping_, [this] {
        Card::Retry retry{};
        bool ok = Card{}.Probe(bearer_.CardPeer(), &retry);
        if (bearer_.CardPeer() && retry != Card::Retry::Never)
            throw mm::CardPeerMissing{retry == Card::Retry::Listener};
        return ok;
    }) {}

void Session::Start(bool gen93, bool transportOnly, int waitFd, bool autoAttach) {
    struct stat st{};
    if (runtime_.fd < 0 || fstat(runtime_.fd, &st) || st.st_uid != 0 ||
        (st.st_mode & 07777) != 0700 || flock(runtime_.fd, LOCK_EX | LOCK_NB))
        throw std::runtime_error("private IMS runtime directory unavailable");
    bearer_.Connect(gen93, transportOnly, waitFd, autoAttach);
    if (transportOnly) return;
    if (stopping_() || !bearer_.Healthy()) throw std::runtime_error("IMS bearer unavailable");
    local = network.Configure(bearer_.local, bearer_.servers, stopping_);
    if (!Healthy()) throw std::runtime_error("IMS link unavailable");
}

bool Session::Healthy() const {
    return !stopping_() && network.Usable() && bearer_.Healthy() && network.Usable();
}

bool Session::Maintain(std::stop_token stop, const std::function<bool()>& onLink) {
    auto result = network.Maintain([&] { return stop.stop_requested() || stopping_(); },
                                    [&] { return bearer_.Healthy() && onLink(); });
    if (stop.stop_requested()) return true;
    if (result == Link::Maintenance::Renewed)
        std::println(std::cerr, "imsd: MT6293 IMS prefix renewed");
    if (result == Link::Maintenance::Retry)
        std::println(std::cerr, "imsd: MT6293 IMS prefix renewal deferred");
    return result != Link::Maintenance::Lost;
}

mm::Release Session::Release(bool rediscover) noexcept {
    bool clean = network.Close();
    auto result = bearer_.Release(rediscover);
    return clean ? result : mm::Release::Incomplete;
}

Subscription Session::Subscriber() const {
    if (Pinned()) {
        // Keep both reads on the selected owner and subscription.
        auto sub = bearer_.Subscriber();
        return {{std::move(sub.imsi), sub.operatorId.substr(0, 3), sub.operatorId.substr(3)},
                std::move(sub.equipment), {}, {}};
    }
    if (!Card{}.Probe()) throw std::runtime_error("USIM unavailable");
    return mm::PrimarySubscription();
}

ProcResult Session::ReadModem(const char* option) const {
    if (Pinned()) {
        if (!CardCurrent()) return {};
        auto result = RunCapture({"mmcli", "-m", ModemPath(), option});
        if (!CardCurrent()) return {};
        return result;
    }
    return RunCapture({"mmcli", "-m", "any", option});
}

std::optional<aka::AkaResult> Session::Authenticate(int, const std::string&, std::span<const std::uint8_t> challenge,
    std::span<const std::uint8_t> token, std::string&) const {
    if (Pinned() && !CardCurrent()) return std::nullopt;
    auto result = Card{}.Authenticate(challenge, token, bearer_.CardPeer());
    if (Pinned() && !CardCurrent()) return std::nullopt;
    return result;
}

// The parent keeps the connected socket and authorization alive through
// fork. Only the media child clears close-on-exec for these descriptors.
namespace {
struct ConnectedMedia final : MediaLaunch {
    link::Fd rtp{-1};
    RtpPolicy gate;
};
} // namespace

std::unique_ptr<MediaLaunch> Session::PrepareMedia(const engine::MediaLeg& leg,
    const std::string& binary, const std::string& local, int port, const std::string&,
    const std::atomic<bool>& stopping) {
    auto launch = std::make_unique<ConnectedMedia>();
    if (leg.payloadType > 127) return {};
    if (policy_) std::println(std::cerr, "imsd: negotiated codec {}", leg.codec);
    std::string peer;
    try {
        peer = Media::SdpPeer(leg.remoteIp);
        launch->socket = launch->rtp.fd = mediaRoute_.Open(network, local, peer, leg.remotePort);
    } catch (const std::exception&) {
        std::println(std::cerr, "imsd: cannot establish IMS media route");
        return {};
    }
    launch->argv = {binary, "--connected-udp", std::to_string(launch->socket), std::to_string(leg.payloadType)};
    if (policy_) {
        if (!launch->gate.Request(local, port, peer, leg.remotePort) || !network.Usable() || stopping.load()) {
            std::println(std::cerr, "imsd: RTP authorization failed");
            mediaRoute_.Close();
            return {};
        }
        launch->policy = launch->gate.Fd();
        launch->argv.push_back(std::to_string(launch->policy));
    }
    return launch;
}

} // namespace imsd::mtk_soc
