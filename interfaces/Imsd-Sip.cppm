// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

/*
Imsd:Sip — SIP message text layer + TCP framing.

Deliberately a text layer, not a full RFC 3261 parser: the engine works on
whole messages as strings and pulls out exactly what it needs (headers,
status codes, the granted registration lifetime, the interval a Min-SE
names), which keeps every message loggable and testable as text. A header is asked for by its long name and
found under that or its compact form (RFC 3261 7.3.3). Edge-case behavior
(empty header values, line anchoring, white space before the colon,
keepalive discards) is pinned by tests/Sip — a change that flips one of
those tests is a behavior change, not a cleanup.

Pure std C++ (no GLib).
*/

export module Imsd:Sip;
import std;

namespace imsd::sip {

    constexpr char AsciiLower(char c) {
        return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : c;
    }

    constexpr bool IEqualsPrefix(std::string_view text, std::string_view prefix) {
        if (text.size() < prefix.size()) return false;
        for (std::size_t i = 0; i < prefix.size(); i++)
            if (AsciiLower(text[i]) != AsciiLower(prefix[i])) return false;
        return true;
    }

    // spaces, tabs, CR, LF off both ends
    constexpr std::string_view Trim(std::string_view s) {
        while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n'))
            s.remove_prefix(1);
        while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n'))
            s.remove_suffix(1);
        return s;
    }

    // Where the piece of `s` that begins at `from` ends: at the first `sep`
    // outside a quoted string (RFC 3261 25.1: in one, a backslash takes the
    // next character with it), or at the end of `s`.
    constexpr std::size_t PieceEnd(std::string_view s, std::size_t from, char sep) {
        bool quoted = false;
        for (std::size_t i = from; i < s.size(); i++) {
            if (quoted && s[i] == '\\') i++;
            else if (s[i] == '"') quoted = !quoted;
            else if (!quoted && s[i] == sep) return i;
        }
        return s.size();
    }

    // Iterate the \n-separated lines of the header section (any trailing CR
    // stays on the line and is stripped by Trim when a value is extracted).
    // The first empty line after a line of text ends the headers (RFC 3261
    // 7): a body line that spells a header name — a text someone typed, or
    // UCS-2 bytes that happen to — is never read as one. Empty lines before
    // the first line of text (a keepalive's CRLFs ahead of a message) are
    // skipped.
    template <typename F>
    void ForEachLine(std::string_view msg, F&& f) {
        std::size_t pos = 0;
        bool started = false;
        while (pos <= msg.size()) {
            std::size_t nl = msg.find('\n', pos);
            std::string_view line = msg.substr(pos, nl == std::string_view::npos ? std::string_view::npos : nl - pos);
            const bool blank = line.empty() || line == "\r";
            if (blank && started) return;
            if (!blank) {
                started = true;
                if (!f(line)) return;
            }
            if (nl == std::string_view::npos) return;
            pos = nl + 1;
        }
    }

    // The one-letter form a header name may be written in (RFC 3261 7.3.3:
    // "Implementations MUST accept both the long and short forms of each
    // header name"): the ten RFC 3261 defines (its section 20), and those
    // of the two extension headers imsd reads that have one — Event (RFC
    // 6665 7.3) and Session-Expires (RFC 4028 4). 0 for any other name:
    // whoever starts reading another extension header adds its form here.
    constexpr char CompactForm(std::string_view name) {
        constexpr std::pair<std::string_view, char> Forms[] = {
            {"Call-ID", 'i'}, {"Contact", 'm'}, {"Content-Encoding", 'e'}, {"Content-Length", 'l'},
            {"Content-Type", 'c'}, {"From", 'f'}, {"Subject", 's'}, {"Supported", 'k'}, {"To", 't'},
            {"Via", 'v'}, {"Event", 'o'}, {"Session-Expires", 'x'},
        };
        for (const auto& [longForm, letter] : Forms)
            if (name.size() == longForm.size() && IEqualsPrefix(name, longForm)) return letter;
        return 0;
    }

    // The value of a line that begins with the field name `name`: the name
    // anchored at line start (case-insensitive, per RFC 3261 header names),
    // then spaces or tabs, or none, then the colon (RFC 3261 25.1's HCOLON:
    // "Subject      :      lunch" is 7.3.1's example) and at least one
    // character (even just the CR) after it. A bare "Name:\r" line matches
    // with value ""; a "Name:" that ends the buffer does not match.
    // Matching never crosses the line boundary: an empty-valued header
    // yields "", NOT the next line's content (a regex-based implementation
    // whose whitespace class eats the CRLF gets that wrong — pinned by the
    // "bare header" test). A value folded onto further lines (7.3.1) is
    // one line by the time a received message is read here: the framers
    // unfold its header section (Unfolded).
    std::optional<std::string_view> ValueOfField(std::string_view line, std::string_view name) {
        if (!IEqualsPrefix(line, name)) return std::nullopt;
        std::size_t colon = name.size();
        while (colon < line.size() && (line[colon] == ' ' || line[colon] == '\t')) colon++;
        if (colon >= line.size() || line[colon] != ':') return std::nullopt;
        std::string_view rest = line.substr(colon + 1);
        if (rest.empty()) return std::nullopt;
        return Trim(rest);
    }

    // One header line's match to `name`, the long form a reader asks by:
    // the line carries that name, or its compact form.
    std::optional<std::string_view> MatchHeaderLine(std::string_view line, std::string_view name) {
        if (auto v = ValueOfField(line, name)) return v;
        if (const char letter = CompactForm(name)) return ValueOfField(line, std::string_view(&letter, 1));
        return std::nullopt;
    }

    // First run of ASCII digits starting at `s`; nullopt if none.
    std::optional<long> LeadingDigits(std::string_view s) {
        std::size_t n = 0;
        while (n < s.size() && s[n] >= '0' && s[n] <= '9')
            n++;
        if (n == 0) return std::nullopt;
        long v = 0;
        auto [_, ec] = std::from_chars(s.data(), s.data() + n, v);
        if (ec != std::errc{}) return std::nullopt;
        return v;
    }

    // The length a Content-Length value names: the number its leading
    // digits spell (RFC 3261 25.1: 1*DIGIT), zeros before it aside; nullopt
    // where the value begins with no digit. Of a number of more than nine
    // digits the first nine are read — more than a datagram holds, and
    // enough that a stream waits for a body that does not come.
    std::optional<std::size_t> LengthOf(std::string_view v) {
        std::string_view digits = v.substr(0, v.find_first_not_of("0123456789"));
        if (digits.empty()) return std::nullopt;
        while (digits.starts_with('0')) digits.remove_prefix(1);
        std::size_t n = 0;
        for (char c : digits.substr(0, 9)) n = n * 10 + static_cast<std::size_t>(c - '0');
        return n;
    }

    // A CSeq value as its sequence number and its method (RFC 3261 25.1:
    // 1*DIGIT LWS Method): the digits the trimmed value begins with, less
    // the zeros before the number, the spaces or tabs after them, then the
    // method to the value's end. nullopt where no space or tab follows the
    // digits.
    std::optional<std::pair<std::string_view, std::string_view>> CSeqParts(std::string_view v) {
        v = Trim(v);
        const std::size_t digits = v.find_first_not_of("0123456789");
        const std::size_t method = v.find_first_not_of(" \t", digits);
        if (method == digits) return std::nullopt;
        std::string_view number = v.substr(0, digits);
        while (number.starts_with('0')) number.remove_prefix(1);
        return std::pair{number, v.substr(method)};
    }
}

export namespace imsd::sip {

    // Value of the first `name:` header, trimmed; nullopt if absent.
    std::optional<std::string_view> Header(std::string_view msg, std::string_view name) {
        std::optional<std::string_view> out;
        ForEachLine(msg, [&](std::string_view line) {
            if (auto v = MatchHeaderLine(line, name)) {
                out = *v;
                return false;
            }
            return true;
        });
        return out;
    }

    // Every `name:` header value, in order.
    std::vector<std::string_view> Headers(std::string_view msg, std::string_view name) {
        std::vector<std::string_view> out;
        ForEachLine(msg, [&](std::string_view line) {
            if (auto v = MatchHeaderLine(line, name)) out.push_back(*v);
            return true;
        });
        return out;
    }

    // RFC 3261 sections 7.3.1 and 20.32 allow the Require option tags
    // to span several rows, each with its own comma-separated list.
    bool RequiresOption(std::string_view msg, std::string_view tag) {
        if (tag.empty()) return false;
        for (auto row : Headers(msg, "Require")) {
            while (!row.empty()) {
                auto comma = row.find(',');
                auto token = Trim(row.substr(0, comma));
                if (token.size() == tag.size() && IEqualsPrefix(token, tag)) return true;
                if (comma == std::string_view::npos) break;
                row.remove_prefix(comma + 1);
            }
        }
        return false;
    }

    // `msg` without its `name:` header lines: every line of the header
    // section on which Headers would find the name, long or compact
    // (MatchHeaderLine), is left out, and the other lines and the body stay
    // as they are. For P-Access-Network-Info as the builders write it, one
    // line with its value, that is the header whole.
    std::string WithoutHeader(std::string_view msg, std::string_view name) {
        std::string out;
        std::size_t kept = 0;
        ForEachLine(msg, [&](std::string_view line) {
            if (MatchHeaderLine(line, name)) {
                const auto at = static_cast<std::size_t>(line.data() - msg.data());
                out += msg.substr(kept, at - kept);
                kept = std::min(at + line.size() + 1, msg.size());
            }
            return true;
        });
        out += msg.substr(kept);
        return out;
    }

    // The 3-digit code of a "SIP/2.0 NNN ..." response start-line; nullopt
    // for requests / anything else. Only matches at the start of the message.
    std::optional<int> Status(std::string_view msg) {
        constexpr std::string_view Prefix = "SIP/2.0 ";
        if (!msg.starts_with(Prefix) || msg.size() < Prefix.size() + 3) return std::nullopt;
        std::string_view d = msg.substr(Prefix.size(), 3);
        for (char c : d)
            if (c < '0' || c > '9') return std::nullopt;
        int v = 0;
        std::from_chars(d.data(), d.data() + 3, v);
        return v;
    }

    // True for a response of the transaction (callid, cseq) — the reply a
    // wait for that request may judge. A request, another transaction's
    // response or anything else a socket delivers is not. Two CSeqs are
    // equal "if the sequence number and the request method are identical"
    // (RFC 3261 20.16): they are compared so, whatever spaces or tabs part
    // the two and whatever zeros stand before the number.
    bool ResponseOf(std::string_view msg, std::string_view callid, std::string_view cseq) {
        if (!Status(msg).has_value() || Header(msg, "Call-ID") != callid) return false;
        const auto theirs = Header(msg, "CSeq");
        if (!theirs) return false;
        const auto a = CSeqParts(*theirs), b = CSeqParts(cseq);
        return a && b && *a == *b;
    }

    // Retry-After of a response (RFC 3261 20.33), in seconds; nullopt when
    // absent or not a number.
    std::optional<long> RetryAfter(std::string_view msg) {
        auto v = Header(msg, "Retry-After");
        if (!v) return std::nullopt;
        return LeadingDigits(*v);
    }

    // The interval a message's Min-SE names (RFC 4028 5: delta-seconds,
    // then parameters), in seconds: the number its value's leading digits
    // spell, zeros before it aside. nullopt when the header is absent, its
    // value begins with no digit, or the number has more than nine digits.
    std::optional<int> MinSe(std::string_view msg) {
        auto v = Header(msg, "Min-SE");
        if (!v) return std::nullopt;
        const auto n = LeadingDigits(*v);
        if (!n || *n > 999'999'999) return std::nullopt;
        return static_cast<int>(*n);
    }

    // A refused final for the journal: its status line, then the headers
    // that say who refused and for how long — Retry-After (RFC 3261 20.33),
    // Warning (20.43: the node's own words), Reason (RFC 3326), Server
    // (20.35). "503 Service Unavailable; Retry-After: 60; Warning: 399
    // pcscf1.example \"...\"". A bare status code says neither which node
    // nor why: O2 UK answered a refresh 503 twenty-one times and a
    // subscription 500 (alyx, 2026-09-24) and the journal could not tell
    // the P-CSCF from the S-CSCF (ims ledger F17).
    std::string RefusalSummary(std::string_view msg) {
        std::string_view line = msg.substr(0, msg.find_first_of("\r\n"));
        if (line.starts_with("SIP/2.0 ")) line.remove_prefix(8);
        std::string s(Trim(line));
        for (std::string_view name : {"Retry-After", "Warning", "Reason", "Server"})
            for (std::string_view v : Headers(msg, name))
                s += std::format("; {}: {}", name, v);
        return s;
    }

    // Our binding in a reg-event NOTIFY body (RFC 3680 reginfo): the
    // <contact> whose <uri> carries `user` as its SIP user part, across every
    // <registration> of the implicit set (the sip: and the tel: identity
    // list the same contact). Active anywhere = Active; otherwise the first
    // terminated occurrence's event and retry-after attribute; NotListed
    // when no contact of ours is in the document — a partial update about
    // other bindings, or a previous registration's binding (the contact our
    // own fresh registration deactivated, O2 UK 2026-09-24).
    struct RegInfoContact {
        enum class State { NotListed, Active, Terminated };
        State state = State::NotListed;
        std::string event;     // terminated: deactivated | probation | rejected | unregistered | expired | …
        long retryAfter = 0;   // terminated: the retry-after attribute (probation), seconds
    };
    RegInfoContact RegInfoContactState(std::string_view reginfo, std::string_view user) {
        constexpr std::size_t npos = std::string_view::npos;
        RegInfoContact out;
        std::string needle = std::format(":{}@", user);   // sip:<user>@… / sips:<user>@…
        std::size_t pos = 0;
        while ((pos = reginfo.find("<contact", pos)) != npos) {
            std::size_t tagEnd = reginfo.find('>', pos);
            if (tagEnd == npos) break;
            std::string_view tag = reginfo.substr(pos, tagEnd - pos);
            std::size_t end = reginfo.find("</contact>", tagEnd);
            std::string_view body = reginfo.substr(tagEnd + 1, end == npos ? npos : end - tagEnd - 1);
            pos = end == npos ? reginfo.size() : end + 10;
            std::size_t u = body.find("<uri>");
            if (u == npos) continue;
            std::size_t ue = body.find("</uri>", u);
            std::string_view uri = Trim(body.substr(u + 5, ue == npos ? npos : ue - u - 5));
            if (!uri.contains(needle)) continue;
            auto attr = [&](std::string_view name) -> std::string_view {
                std::string key = std::format(" {}=\"", name);
                std::size_t a = tag.find(key);
                if (a == npos) return {};
                std::size_t b = tag.find('"', a + key.size());
                return tag.substr(a + key.size(), b == npos ? npos : b - a - key.size());
            };
            std::string_view state = attr("state");
            if (state == "active") {
                out.state = RegInfoContact::State::Active;
                out.event.clear();
                out.retryAfter = 0;
                return out;
            }
            if (state == "terminated" && out.state == RegInfoContact::State::NotListed) {
                out.state = RegInfoContact::State::Terminated;
                out.event = std::string(attr("event"));
                out.retryAfter = LeadingDigits(attr("retry-after")).value_or(0);
            }
        }
        return out;
    }

    // Where a UDP response to this request must go (RFC 3261 18.2.2): the
    // top Via's sent-by port — unless the Via carries rport, in which case
    // the caller should reply to the request's source port instead
    // (nullopt). Also nullopt when the Via has no explicit port (5060 is
    // the default, but our P-CSCF flows always carry one). Handles
    // "[v6]:port" and "host:port" sent-by forms. rport (RFC 3581) is a
    // parameter by its name, in any case (7.3.1): not those letters in a
    // value or in a longer name. The top Via is the first value of the
    // first Via row: a row may hold a list (7.3.1), and what follows its
    // first comma outside a quoted string is another hop's.
    std::optional<int> ViaResponsePort(std::string_view msg) {
        auto via = Header(msg, "Via");
        if (!via) return std::nullopt;
        std::string_view v = via->substr(0, PieceEnd(*via, 0, ','));
        if (std::size_t sc = v.find(';'); sc != std::string_view::npos) {
            for (std::size_t at = sc; at < v.size();) {   // each parameter, from its semicolon to the next
                const std::size_t next = PieceEnd(v, at + 1, ';');
                std::string_view name = v.substr(at + 1, next - at - 1);
                name = Trim(name.substr(0, name.find('=')));
                if (name.size() == 5 && IEqualsPrefix(name, "rport")) return std::nullopt;
                at = next;
            }
            v = v.substr(0, sc);
        }
        std::size_t colon;
        if (std::size_t br = v.rfind(']'); br != std::string_view::npos)
            colon = v.find(':', br);          // v6: port only after the ]
        else
            colon = v.rfind(':');             // v4/hostname (transport token
                                              // has no colon of its own)
        if (colon == std::string_view::npos) return std::nullopt;
        if (auto p = LeadingDigits(Trim(v.substr(colon + 1))))
            if (*p > 0 && *p < 65536) return static_cast<int>(*p);
        return std::nullopt;
    }

    // Registration lifetime granted by a REGISTER 200 OK: the Contact
    // header's expires= parameter (the registrar's answer for our binding),
    // else the Expires header; nullopt if absent. "expires=" is searched
    // anywhere in each Contact value, not parameter-parsed.
    std::optional<long> GrantedExpires(std::string_view msg) {
        for (std::string_view contact : Headers(msg, "Contact")) {
            std::size_t at = contact.find("expires=");
            if (at != std::string_view::npos)
                if (auto v = LeadingDigits(contact.substr(at + 8))) return v;
        }
        if (auto e = Header(msg, "Expires")) {
            std::string_view v = *e;
            if (!v.empty() && v.find_first_not_of("0123456789") == std::string_view::npos) return LeadingDigits(v);
        }
        return std::nullopt;
    }

    // Caller identity of an inbound request: the number/user of the first
    // P-Asserted-Identity (the network-asserted identity, RFC 3325), falling
    // back to From. Understands "<tel:+31612345678>", "<sip:+31612345678@
    // host;user=phone>" (user part) and bare values; returns "" if neither
    // header yields one. Anonymous callers come out as "anonymous".
    std::string CallerId(std::string_view msg) {
        auto extract = [](std::string_view v) -> std::optional<std::string> {
            std::string_view uri = v;
            std::size_t lt = v.find('<');
            if (lt != std::string_view::npos) {
                std::size_t gt = v.find('>', lt);
                if (gt != std::string_view::npos) uri = v.substr(lt + 1, gt - lt - 1);
            } else {
                std::size_t semi = v.find(';');
                if (semi != std::string_view::npos) uri = v.substr(0, semi);
                uri = Trim(uri);
            }
            if (uri.starts_with("tel:")) {
                std::string_view n = uri.substr(4);
                std::size_t semi = n.find(';');
                if (semi != std::string_view::npos) n = n.substr(0, semi);
                return std::string(n);
            }
            if (uri.starts_with("sip:") || uri.starts_with("sips:")) {
                std::string_view n = uri.substr(uri.find(':') + 1);
                std::size_t end = n.find_first_of("@;");
                if (end == std::string_view::npos) return std::nullopt;
                return std::string(n.substr(0, end));
            }
            return std::nullopt;
        };
        for (std::string_view h : Headers(msg, "P-Asserted-Identity"))
            if (auto n = extract(h)) return *n;
        if (auto f = Header(msg, "From"))
            if (auto n = extract(*f)) return *n;
        return "";
    }

    // The URI of the party a header names — of the first element of the
    // first `name:` header's value: what stands in its angle brackets, a
    // quoted display name before them passed over, or a bare URI up to its
    // first parameter or the next element —
    // the Request-URI of a request to that party (the IP-SM-GW of a
    // delivered short message, TS 24.341 5.3.2.4: its P-Asserted-Identity).
    // nullopt when the header is absent or that element gives no URI — a
    // URI with an ASCII control character, a space, `<`, `>` or `"` in it
    // is none: it would stand in a request line as it is.
    std::optional<std::string> HeaderUri(std::string_view msg, std::string_view name) {
        auto v = Header(msg, name);
        if (!v) return std::nullopt;
        std::string_view uri = *v;
        std::size_t at = 0;
        if (uri.starts_with('"'))   // a quoted display name: its `<`, `,` and `;` are not the value's
            for (at = 1; at < uri.size() && uri[at] != '"'; at++)
                if (uri[at] == '\\') at++;
        const std::size_t stop = uri.find_first_of("<,;", at);
        if (stop != std::string_view::npos && uri[stop] == '<') {
            const std::size_t gt = uri.find('>', stop);
            if (gt == std::string_view::npos) return std::nullopt;
            uri = uri.substr(stop + 1, gt - stop - 1);
        } else {
            uri = Trim(uri.substr(0, stop));   // a bare URI; a value that begins with a quote is none below
        }
        if (uri.empty() || !uri.contains(':')) return std::nullopt;
        for (unsigned char c : uri)
            if (c <= 0x20 || c == 0x7F || c == '<' || c == '>' || c == '"') return std::nullopt;
        return std::string(uri);
    }

    // A header section with its folds taken out. RFC 3261 7.3.1: "Header
    // fields can be extended over multiple lines by preceding each extra
    // line with at least one SP or horizontal tab (HT). The line break and
    // the whitespace at the beginning of the next line are treated as a
    // single SP character." So a line break that a space or a tab follows
    // becomes, with that white space, one space; every other byte is kept.
    std::string Unfolded(std::string_view head) {
        std::string out;
        out.reserve(head.size());
        for (std::size_t i = 0; i < head.size();) {
            const std::string_view next = head.substr(i + 1);
            if (head[i] == '\n' && (next.starts_with(' ') || next.starts_with('\t'))) {
                if (out.ends_with('\r')) out.pop_back();
                out.push_back(' ');
                const std::size_t text = next.find_first_not_of(" \t");
                i = text == std::string_view::npos ? head.size() : i + 1 + text;
            } else {
                out.push_back(head[i++]);
            }
        }
        return out;
    }

    // The body of a message: what follows the header terminator, empty
    // without one.
    std::string_view Body(std::string_view msg) {
        std::size_t at = msg.find("\r\n\r\n");
        return at == std::string_view::npos ? std::string_view{} : msg.substr(at + 4);
    }

    // SIP-over-TCP stream framing, transport-free: feed received bytes into
    // Append(), pull complete messages (headers + Content-Length body) out
    // of TryExtract(). Leading CRLFs (RFC 5626 keepalive pongs) are
    // discarded. A message comes out with its header section unfolded
    // (Unfolded) and its body as it came.
    class FrameBuffer {
    public:
        void Append(std::string_view data) { buf_.append(data); }

        // One complete SIP message off the front of the buffer, or nullopt
        // if more bytes are needed. Content-Length is located with the same
        // line-anchored matching rules as Header(), in the unfolded header
        // section.
        std::optional<std::string> TryExtract() {
            std::size_t keep = buf_.find_first_not_of("\r\n");
            buf_.erase(0, keep == std::string::npos ? buf_.size() : keep);
            std::size_t idx = buf_.find("\r\n\r\n");
            if (idx == std::string::npos) return std::nullopt;
            std::string msg = Unfolded(std::string_view(buf_).substr(0, idx));
            long clen = 0;
            if (auto v = Header(msg, "Content-Length")) clen = static_cast<long>(LengthOf(*v).value_or(0));
            std::size_t total = idx + 4 + static_cast<std::size_t>(clen);
            if (buf_.size() < total) return std::nullopt;
            msg.append(buf_, idx, total - idx);
            buf_.erase(0, total);
            return msg;
        }

        std::size_t Size() const { return buf_.size(); }

    private:
        std::string buf_;
    };

    // The SIP message carried by one UDP datagram (RFC 3261 18.3): a
    // datagram is never accumulated with the next. Leading CRLFs (an RFC
    // 5626 keepalive pong) are not a message → nullopt, no problem. A
    // Content-Length that fits truncates the body to it; one that does not
    // fit is a truncated datagram → nullopt with `problem` set; no
    // Content-Length means the body is the rest of the datagram. A datagram
    // without a header terminator is malformed → nullopt with `problem`.
    // The message comes out with its header section unfolded (Unfolded),
    // where the Content-Length is read, and its body as it came.
    std::optional<std::string> DatagramMessage(std::string_view d, std::string* problem = nullptr) {
        std::size_t start = d.find_first_not_of("\r\n");
        if (start == std::string_view::npos) return std::nullopt;
        d.remove_prefix(start);
        std::size_t idx = d.find("\r\n\r\n");
        if (idx == std::string_view::npos) {
            if (problem) *problem = std::format("datagram without a header terminator ({} bytes)", d.size());
            return std::nullopt;
        }
        std::size_t body = d.size() - (idx + 4);
        std::string msg = Unfolded(d.substr(0, idx));
        if (auto v = Header(msg, "Content-Length")) {
            if (const auto length = LengthOf(*v)) {
                const std::size_t clen = *length;
                if (clen > body) {
                    if (problem) *problem = std::format("datagram truncated (Content-Length {} > {} body bytes)", clen, body);
                    return std::nullopt;
                }
                body = clen;
            }
        }
        msg.append(d.substr(idx, 4 + body));
        return msg;
    }

    // RFC 3261 18.3 of a datagram that ends before its message's body does:
    // "If the message is a response, it MUST be discarded. If the message
    // is a request, the element SHOULD generate a 400 (Bad Request)
    // response." The header section of such a request, unfolded (Unfolded),
    // with the empty line that ends it and no body — what the 400 is built
    // from — or nullopt for every other datagram: one whose body is all
    // there, by its Content-Length or for want of one; one without an end
    // of headers; one whose first line is no request's; an ACK or a CANCEL.
    // A request's first line ends with the SIP version (7.1: "Request-Line
    // = Method SP Request-URI SP SIP-Version CRLF") and a status line
    // begins with it (7.2), in whatever letter case ("The SIP-Version
    // string is case-insensitive"): a response is none, and neither are
    // bytes that are no SIP. imsd keeps nothing of a request it answers so,
    // and of an element that keeps nothing 8.2.7 says: "A stateless UAS
    // MUST ignore ACK requests." "A stateless UAS MUST ignore CANCEL
    // requests."
    std::optional<std::string> CutShortRequest(std::string_view d) {
        const std::size_t start = d.find_first_not_of("\r\n");
        if (start == std::string_view::npos) return std::nullopt;
        d.remove_prefix(start);
        const std::size_t idx = d.find("\r\n\r\n");
        if (idx == std::string_view::npos) return std::nullopt;
        std::string head = Unfolded(d.substr(0, idx));
        const auto length = Header(head, "Content-Length").and_then(LengthOf);
        if (!length || *length <= d.size() - (idx + 4)) return std::nullopt;
        const std::string_view line = std::string_view(head).substr(0, head.find("\r\n"));
        const std::string_view last = line.substr(line.rfind(' ') + 1);   // of a line without a space, the line
        if (last.size() != 7 || !IEqualsPrefix(last, "SIP/2.0") || IEqualsPrefix(line, "SIP/")) return std::nullopt;
        if (line.starts_with("ACK ") || line.starts_with("CANCEL ")) return std::nullopt;
        head.append("\r\n\r\n");
        return head;
    }
}
