// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <sys/socket.h>

namespace imsd::mtk_soc {

// One bounded exchange with the MediaTek SoC plugin. The plugin owns the AT
// port and the application selection. Nothing sensitive goes in argv.
class Card {
    int (*connect_)(int, const sockaddr*, socklen_t) = ::connect;
    int (*getsockopt_)(int, int, int, void*, socklen_t*) = ::getsockopt;

public:
    Card() = default;
    Card(decltype(connect_) openPeer, decltype(getsockopt_) readOption)
        : connect_(openPeer), getsockopt_(readOption) {}

    enum class Retry { Never, OnChange, Listener };

private:
    std::optional<std::vector<std::uint8_t>> Exchange(std::span<const std::uint8_t> request,
                                                      unsigned expected = 0, Retry* retry = nullptr) const;

public:
    bool Probe(unsigned expected = 0, Retry* retry = nullptr) const;

    std::optional<imsd::aka::AkaResult> Authenticate(std::span<const std::uint8_t> challenge,
                                                     std::span<const std::uint8_t> token,
                                                     unsigned expected = 0) const;
};

} // namespace imsd::mtk_soc
