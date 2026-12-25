// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "mm/bearer.hpp"

namespace imsd::mtk_soc {

inline constexpr char MtkIms[] = "org.freedesktop.ModemManager1.Modem.MtkIms";

// Keep USIM operations on the same unique owner, modem and unlocked SIM
// as the bearer. Only ModemManager performs application selection and AT I/O.
class Card : protected mm::Client {
protected:
    std::string sim_;

    static void CheckPlatform(const mm::Value& modem);
    bool SimCurrent() const;
    void ProbeSim() const;

public:
    bool Probe(GDBusConnection* connection = nullptr);
    std::optional<aka::AkaResult> Authenticate(std::span<const std::uint8_t> challenge,
                                               std::span<const std::uint8_t> token) const;
};

} // namespace imsd::mtk_soc
