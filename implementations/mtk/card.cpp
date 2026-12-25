// SPDX-License-Identifier: GPL-3.0-only

#include <gio/gio.h>
#include <string.h>
#include <unistd.h>

import std;
import Imsd;

#include "mtk/card.hpp"
#include "mtk/platform.hpp"

namespace imsd::mtk_soc {

void Card::CheckPlatform(const mm::Value& modem) {
    auto plugin = mm::Text(modem, "Plugin");
    auto drivers = mm::Field(modem, "Drivers", "as");
    GVariantIter iter;
    g_variant_iter_init(&iter, drivers.get());
    const char* driver;
    while (g_variant_iter_next(&iter, "&s", &driver))
        if (Supports(plugin, driver)) return;
    throw std::runtime_error("unsupported MediaTek SoC modem");
}

bool Card::SimCurrent() const {
    try {
        if (sim_.empty() || Owner() != owner_ || Credential("GetConnectionUnixUser") != geteuid())
            return false;
        auto modem = Properties(modem_, mm::Modem);
        CheckPlatform(modem);
        return UnlockedSim(modem) == sim_ && Owner() == owner_;
    } catch (const std::runtime_error&) { return false; }
}

void Card::ProbeSim() const {
    mm::Check(SimCurrent());
    Call(modem_.c_str(), MtkIms, "ProbeSim", g_variant_new("(o)", sim_.c_str()), "()", 20);
    mm::Check(SimCurrent());
}

bool Card::Probe(GDBusConnection* connection) {
    sim_.clear();
    try {
        OpenBus(connection);
        SelectModem(false);
        sim_ = UnlockedSim(Properties(modem_, mm::Modem));
        ProbeSim();
        return true;
    } catch (const std::runtime_error&) {
        sim_.clear();
        return false;
    }
}

std::optional<aka::AkaResult> Card::Authenticate(std::span<const std::uint8_t> challenge,
                                                std::span<const std::uint8_t> token) const {
    if (challenge.size() != 16 || token.size() != 16 || !SimCurrent()) return std::nullopt;
    auto bytes = [](std::span<const std::uint8_t> value) {
        return g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, value.data(), value.size(), 1);
    };
    try {
        // A timeout may follow a completed APDU. Never replay a challenge.
        auto reply = Call(modem_.c_str(), MtkIms, "Authenticate",
                          g_variant_new("(o@ay@ay)", sim_.c_str(), bytes(challenge), bytes(token)),
                          "(ay)", 20);
        if (!SimCurrent()) return std::nullopt;
        gsize size{};
        auto data = static_cast<const std::uint8_t*>(g_variant_get_fixed_array(reply.get(), &size, 1));
        if (size < 2 || size > 258 || data[size - 2] != 0x90 || data[size - 1] != 0)
            return std::nullopt;
        auto answer = aka::ParseApduAnswer({data, size});
        if (!answer) return std::nullopt;
        auto result = aka::ParseAkaResponse(*answer);
        explicit_bzero(answer->data.data(), answer->data.size());
        return result;
    } catch (const std::runtime_error&) { return std::nullopt; }
}

} // namespace imsd::mtk_soc
