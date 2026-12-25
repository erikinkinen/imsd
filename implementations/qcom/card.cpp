// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

import std;
import Imsd;

#include "process.hpp"
#include "qcom/card.hpp"

namespace imsd::qcom::card {
namespace {

// value after "completed:" — integer or the hex ("AB:CD:..") token
std::optional<long> CompletedInt(std::string_view out) {
    constexpr std::string_view key = "completed: ";
    auto at = out.find(key);
    if (at == std::string_view::npos) return std::nullopt;
    auto first = out.data() + at + key.size();
    if (first == out.data() + out.size() || *first < '0' || *first > '9') return std::nullopt;
    long number = 0;
    if (std::from_chars(first, out.data() + out.size(), number).ec != std::errc{}) return std::nullopt;
    return number;
}
std::optional<std::string> CompletedHex(std::string_view out) {
    std::size_t at = out.find("completed:");
    if (at == std::string_view::npos) return std::nullopt;
    std::size_t i = at + 10;
    while (i < out.size() && (out[i] == ' ' || out[i] == '\t')) i++;
    std::size_t start = i;
    auto ok = [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') ||
               (c >= 'a' && c <= 'f') || c == ':';
    };
    while (i < out.size() && ok(out[i])) i++;
    if (i == start) return std::nullopt;
    std::string s(out.substr(start, i - start));
    std::string h;
    for (char c : s) if (c != ':') h.push_back(static_cast<char>(std::tolower(c)));
    return h;
}

// ---- the card, through qmicli's UIM logical channels ----------------------

// A logical channel to one application of the card: opened on the
// application's AID, closed when the object goes. Exchange sends one command
// and returns the card's answer to it; Transmit also sends what the card asks
// for after it (imsd::aka::ApduFollowUp, for an answer without data: GET
// RESPONSE for '61 XX', a command without data again with the length a
// '6C XX' names — two follow-ups at most) and returns the last answer.
// nullopt when one of the exchanges
// brought no answer with a status word back: qmicli printed none, or fewer
// than two bytes.
class UimChannel {
public:
    UimChannel(int slot, std::string_view aid) : slot_(slot) {
        auto open = RunCapture({"qmicli", "-d", "qrtr://0", std::format("--uim-open-logical-channel={},{}", slot, aid)});
        if (auto ch = CompletedInt(open.out)) channel_ = static_cast<int>(*ch);
    }
    UimChannel(const UimChannel&) = delete;
    UimChannel& operator=(const UimChannel&) = delete;
    ~UimChannel() {
        if (channel_ >= 0) RunCapture({"qmicli", "-d", "qrtr://0", std::format("--uim-close-logical-channel={},{}", slot_, channel_)});
    }
    bool Open() const { return channel_ >= 0; }
    int Number() const { return channel_; }
    std::optional<imsd::aka::ApduAnswer> Exchange(std::string_view apdu) const {
        auto r = RunCapture({"qmicli", "-d", "qrtr://0", std::format("--uim-send-apdu={},{},{}", slot_, channel_, apdu)});
        auto hex = CompletedHex(r.out);
        if (!hex) return std::nullopt;
        auto bytes = imsd::util::FromHex(*hex);
        if (!bytes) return std::nullopt;
        return imsd::aka::ParseApduAnswer(*bytes);
    }
    std::optional<imsd::aka::ApduAnswer> Transmit(std::string apdu) const {
        auto answer = Exchange(apdu);
        for (int i = 0; answer && i < 2; i++) {
            auto next = imsd::aka::ApduFollowUp(channel_, apdu, *answer);
            if (!next) break;
            apdu = std::move(*next);
            answer = Exchange(apdu);
        }
        return answer;
    }
private:
    int slot_;
    int channel_ = -1;
};

} // namespace

// The identity the card's ISIM application holds (TS 24.229 5.1.1.1A): the
// private identity of EF_IMPI, the home domain of EF_DOMAIN and the public
// identity of EF_IMPU's first record (GSMA IR.92 2.2.1), read over a logical
// channel on the application with the commands that read two reporters'
// cards (AGENTS.md §13); a SELECT's '61 XX' is taken for the file selected
// and the control parameters it offers are not fetched, as there. nullopt,
// with `why` saying what was missing, when it gives none.
std::optional<imsd::aka::Identity> ReadIsimIdentity(int slot, const imsd::aka::IsimApp& app, const imsd::aka::Identity& derived, std::string& why) {
    UimChannel ch(slot, app.aid);
    if (!ch.Open()) { why = "no logical channel opened on it"; return std::nullopt; }
    auto read = [&](std::uint16_t file, std::string_view name, bool record) -> std::optional<std::string> {
        auto selected = ch.Exchange(imsd::aka::BuildSelectFileApdu(ch.Number(), file));
        if (!selected) { why = std::format("{}: no answer with a status word to the SELECT", name); return std::nullopt; }
        if (!imsd::aka::Selected(*selected)) { why = std::format("{}: the SELECT answered {}", name, selected->Status()); return std::nullopt; }
        auto got = ch.Transmit(record ? imsd::aka::BuildReadRecordApdu(ch.Number(), 1) : imsd::aka::BuildReadBinaryApdu(ch.Number()));
        if (!got) { why = std::format("{}: an exchange of the read brought no answer with a status word", name); return std::nullopt; }
        if (!imsd::aka::HoldsRead(*got)) { why = std::format("{}: the read answered {}", name, got->Status()); return std::nullopt; }
        auto value = imsd::aka::ParseIsimValue(got->data);
        if (!value) why = std::format("{}: no value in the {} bytes read", name, got->data.size());
        return value;
    };
    auto impi = read(imsd::aka::EfImpi, "EF_IMPI", false);
    if (!impi) return std::nullopt;
    auto domain = read(imsd::aka::EfDomain, "EF_DOMAIN", false);
    if (!domain) return std::nullopt;
    auto impu = read(imsd::aka::EfImpu, "EF_IMPU record 1", true);
    if (!impu) return std::nullopt;
    auto id = imsd::aka::IsimIdentity(derived, *impi, *domain, *impu);
    if (!id) why = std::format("EF_IMPI '{}', EF_DOMAIN '{}' and EF_IMPU record 1 '{}' are no identity imsd can register", *impi, *domain, *impu);
    return id;
}

// One AUTHENTICATE in the application `aid` of the card in the selected slot;
// `what` says why there is no result.
std::optional<imsd::aka::AkaResult> Authenticate(int slot, const std::string& aid, std::span<const std::uint8_t> rand16, std::span<const std::uint8_t> autn16, std::string& what) {
    UimChannel ch(slot, aid);
    if (!ch.Open()) { what = "no logical channel opened"; return std::nullopt; }
    auto answer = ch.Transmit(imsd::aka::BuildAkaApdu(ch.Number(), rand16, autn16));
    if (!answer) { what = "an exchange brought no answer with a status word"; return std::nullopt; }
    auto result = imsd::aka::ParseAkaResponse(*answer);
    if (!result) {
        what = answer->data.empty() ? std::format("status word {}", answer->Status())
             : answer->data[0] == 0xDC ? std::string("a synchronisation failure, tag DC")
             : std::format("{} bytes that are no AKA result, status word {}", answer->data.size(), answer->Status());
    }
    return result;
}

std::optional<sms::SmsParameters> ReadSmsp() {
    auto r = RunCapture({"qmicli", "-d", "qrtr://0", "--uim-read-record=file=0x3F00-0x7FFF-0x6F42,record-number=1"});
    return sms::ParseSmsp(sms::ParseQmicliReadResult(r.out));
}

} // namespace imsd::qcom::card
