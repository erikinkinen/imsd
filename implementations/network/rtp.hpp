// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "network/link.hpp"

namespace imsd::network {

// RTP can share a destination with a SIP proxy or another network's
// application. Only the negotiated UDP flow on the IMS link gets a route.
class Media {
    using Args = link::Args;

public:
    struct Profile {
        int port;
        std::string table;
        std::string priority;
    };

    struct System {
        std::function<std::string(const Args&)> ip = Ip;
        std::function<int(const sockaddr_in6&)> bind;
        std::function<void(int, const sockaddr_in6&)> connect;
    };

    Media(Profile profile, System ops);
    Media(const Media&) = delete;
    Media& operator=(const Media&) = delete;
    ~Media();

    // SDP can spell the same endpoint several ways. Use one address for
    // the local-address check, the routing policy and the firewall request.
    static std::string SdpPeer(const std::string& text);

    // The link outlives the policy. The caller owns the returned descriptor,
    // inherited only by the media child, and calls Close after reaping it.
    int Open(const Link& link, const std::string& local, const std::string& peer, int port);
    bool Close() noexcept;

private:
    void CheckFree(const std::string& text, bool rules) const;
    void Verify(const std::string& result, const std::string& local) const;
    void Apply(Args command, Args& undo);

    Profile profile_;
    System sys_;
    const Link* link_ = nullptr;
    Args rule_, route_;
};

} // namespace imsd::network
