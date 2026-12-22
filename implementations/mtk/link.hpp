// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "mtk/platform.hpp"
#include "network/rtp.hpp"

namespace imsd::mtk_soc {

namespace link = network::link;
using network::ValidAddress;
using network::ValidLinkLocal;

// The CCMNI mapping identifies a bearer even when the kernel reuses the
// interface name. Apply the same profile to setup, renewal and teardown.
class Link final : public network::Link {
public:
    explicit Link(System ops = {})
        : network::Link({Platform::ImsDevice, Platform::Mapping, Platform::MappingCount}, std::move(ops)) {}
};

class Media final : public network::Media {
public:
    static constexpr int Port = 50004;

    explicit Media(System ops = {})
        : network::Media({Port, "1074", "10740"}, std::move(ops)) {}
};

} // namespace imsd::mtk_soc
