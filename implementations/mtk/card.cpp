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

namespace {

// A short APDU carries up to 256 response bytes plus SW1 and SW2.
struct Response {
    std::uint8_t bytes[258]{};
    ~Response() { explicit_bzero(bytes, sizeof bytes); }
};

} // namespace

std::size_t Card::Exchange(std::span<const std::uint8_t> command,
                           std::span<std::uint8_t, 258> response) const {
    mm::Check(SimCurrent());
    // An empty AID asks the manager to select the current USIM. The same
    // bus connection owns the channel until Close or the inactivity timeout.
    auto open = Call(sim_.c_str(), Uicc, "OpenChannel", g_variant_new("(ayyu)", nullptr, 0x0c, 0u),
                     "(oyay)", 20);
    const char* path;
    guint8 session;
    GVariant* selected;
    g_variant_get(open.get(), "(&oy@ay)", &path, &session, &selected);
    mm::Value selection(selected, g_variant_unref);
    mm::Check(mm::ObjectPath(path, sim_ + "/Channel/"));
    auto close = [&] { Call(path, UiccChannel, "Close", nullptr, "()", 20); };
    auto send = [&](std::span<const std::uint8_t> apdu) {
        mm::Check(SimCurrent());
        // The channel object supplies the CLA channel bits.
        auto bytes = g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, apdu.data(), apdu.size(), 1);
        return Call(path, UiccChannel, "SendApdu", g_variant_new("(@ay)", bytes), "(ay)", 20);
    };
    auto complete = [&](mm::Value part) {
        std::size_t used = 0;
        for (unsigned step = 0; ; ++step) {
            gsize len{};
            auto data = static_cast<const guint8*>(g_variant_get_fixed_array(part.get(), &len, 1));
            mm::Check(len >= 2 && len <= response.size() - used);
            std::copy_n(data, len, response.data() + used);
            used += len - 2;
            auto sw1 = response[used], sw2 = response[used + 1];
            if ((sw1 == 0x90 && sw2 == 0) || sw1 == 0x91) return used + 2;
            // Keep any partial data. Only GET RESPONSE may be repeated
            // with a corrected Le. Never replay AUTHENTICATE.
            mm::Check(step < 4 && (sw1 == 0x61 || sw1 == 0x9f ||
                                   (step && len == 2 && sw1 == 0x6c)));
            const std::uint8_t getResponse[]{0, 0xc0, 0, 0, sw2};
            part = send(getResponse);
        }
    };
    std::size_t size;
    try {
        mm::Check(session >= 1 && session <= 19);
        complete(std::move(selection));
        size = complete(send(command));
    } catch (...) {
        close();
        throw;
    }
    close();
    mm::Check(SimCurrent());
    return size;
}

void Card::ProbeSim() const {
    // SELECT EF_UST by file identifier without requesting its contents.
    constexpr std::uint8_t select[]{0, 0xa4, 0, 0x0c, 2, 0x6f, 0x38};
    Response response;
    Exchange(select, response.bytes);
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
    if (challenge.size() != 16 || token.size() != 16) return std::nullopt;
    // TS 31.102 AUTHENTICATE in the 3G security context, RAND then AUTN.
    struct Request {
        std::uint8_t bytes[39]{0, 0x88, 0, 0x81, 34, 16};
        ~Request() { explicit_bzero(bytes, sizeof bytes); }
    } request;
    std::copy_n(challenge.data(), 16, request.bytes + 6);
    request.bytes[22] = 16;
    std::copy_n(token.data(), 16, request.bytes + 23);
    try {
        Response response;
        auto size = Exchange(request.bytes, response.bytes);
        // TS 31.102, successful 3G authentication. Check all lengths
        // before copying any keys. The card may append an eight-byte Kc.
        const auto* data = response.bytes;
        if (size < 2 || data[0] != 0xdb || data[1] < 4 || data[1] > 16) return std::nullopt;
        std::size_t keys = 2 + data[1];
        std::size_t end = keys + 2 * (1 + 16);
        if (size < end + 2 || data[keys] != 16 || data[keys + 17] != 16 ||
            (size != end + 2 && !(size == end + 11 && data[end] == 8))) return std::nullopt;
        return aka::ParseAkaResponse({data, size});
    } catch (const std::runtime_error&) { return std::nullopt; }
}

} // namespace imsd::mtk_soc
