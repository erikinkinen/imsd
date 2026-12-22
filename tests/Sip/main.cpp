// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

// Imsd:Sip unit tests — header access (compact forms and white space before
// the colon among it), status-line parsing, granted-expires extraction,
// caller-identity extraction, the port a Via names for the response
// (ViaResponsePort), the two framers — the TCP frame buffer (split delivery,
// keepalive pongs, pipelined messages) and a datagram's (DatagramMessage),
// with the Content-Length they read and the unfolding of a folded header
// section (Unfolded) —, a request whose datagram ends before its body does
// (CutShortRequest), a refused final's Retry-After and summary (RetryAfter,
// RefusalSummary), the interval a 422's Min-SE names (MinSe), transaction
// matching (ResponseOf), our binding in a
// reg-event document (RegInfoContactState), HeaderUri and Body, and a
// message less every line on which one header is found (WithoutHeader).
// These pin the module's edge-case behavior; see the module header before
// "fixing" one.
import std;
import Imsd;

using namespace imsd::sip;

namespace {
    int Failures = 0;

    void Check(bool cond, std::string_view msg) {
        if (!cond) {
            std::println(std::cerr, "FAIL: {}", msg);
            ++Failures;
        }
    }

    const std::string Resp200 =
        "SIP/2.0 200 OK\r\n"
        "Via: SIP/2.0/TCP [2001:db8::1]:45061;branch=z9hG4bK1\r\n"
        "Via: SIP/2.0/TCP [2001:db8::2]:5060;branch=z9hG4bK2\r\n"
        "From: <sip:user@ims.mnc001.mcc001.3gppnetwork.org>;tag=abc\r\n"
        "To: <sip:user@ims.mnc001.mcc001.3gppnetwork.org>;tag=def\r\n"
        "Call-ID: 12345@host\r\n"
        "CSeq: 2 REGISTER\r\n"
        "contact: <sip:user@[2001:db8::1]:45061>;expires=600000\r\n"
        "P-Associated-URI: <sip:+31612345678@ims.mnc001.mcc001.3gppnetwork.org>\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
}

int main() {
    {
        constexpr auto fields = "Require: timer\r\nrEQuiRe: foo,\t100Rel , precondition\r\n\r\n";
        Check(RequiresOption(fields, "100rel") && RequiresOption(fields, "precondition"), "second Require row and mixed list");
        Check(RequiresOption(fields, "timer") && !RequiresOption(fields, ""), "first option and empty query");
        Check(!RequiresOption("Require: x100rel, 100rel-v2\r\n", "100rel"), "Require tags must match in full");
        Check(!RequiresOption("Supported: 100rel\r\n\r\nRequire: 100rel\r\n", "100rel"), "ignore Supported and body");
    }
    // ---- Status
    Check(Status(Resp200) == 200, "Status parses 200");
    Check(Status("SIP/2.0 183 Session Progress\r\n\r\n") == 183, "Status parses 183");
    Check(!Status("INVITE sip:+31@x SIP/2.0\r\n\r\n").has_value(), "Status rejects a request start-line");
    Check(!Status("SIP/2.0 xx3\r\n").has_value(), "Status rejects non-digits");

    // ---- Header / Headers
    Check(Header(Resp200, "Call-ID") == "12345@host", "Header finds Call-ID");
    Check(Header(Resp200, "call-id") == "12345@host", "Header is case-insensitive (query)");
    Check(Header(Resp200, "Contact") == "<sip:user@[2001:db8::1]:45061>;expires=600000", "Header is case-insensitive (message)");
    Check(!Header(Resp200, "Route").has_value(), "Header absent -> nullopt");
    Check(Header(Resp200, "CSeq") == "2 REGISTER", "Header trims the value");
    Check(Headers(Resp200, "Via").size() == 2, "Headers returns every Via");
    Check(Headers(Resp200, "Via")[1] == "SIP/2.0/TCP [2001:db8::2]:5060;branch=z9hG4bK2", "Headers keeps order");
    // name must sit at line start: "P-Associated-URI" must not match "URI"
    Check(!Header(Resp200, "URI").has_value(), "Header anchors at line start");
    // bare "Name:" (only CR after the colon) matches with empty value
    Check(Header("X-Empty:\r\nX-Real: v\r\n\r\n", "X-Empty") == "", "bare header matches with empty value");
    // a header read stops at the first empty line: a body line spelling a header name is no header
    const std::string BodyVia =
        "MESSAGE sip:a@b SIP/2.0\r\n"
        "Via: SIP/2.0/TCP [2001:db8::1]:5060;branch=z9hG4bK1\r\n"
        "Call-ID: c1@h\r\n"
        "Content-Length: 36\r\n"
        "\r\n"
        "hi\r\nVia: SIP/2.0/UDP body:5060\r\nX-Body: here\r\n";
    Check(Headers(BodyVia, "Via").size() == 1 && Header(BodyVia, "Call-ID") == "c1@h", "Headers stops at the blank line: the body's Via is no Via");
    Check(!Header(BodyVia, "X-Body").has_value(), "Header never reads the body");
    Check(Header("\r\n\r\nSIP/2.0 200 OK\r\nCall-ID: k\r\n\r\n", "Call-ID") == "k", "empty lines before the first line of text (a keepalive's CRLFs) are skipped");

    // ---- compact forms (RFC 3261 7.3.3: "MUST accept both the long and short forms of each header name")
    {
        // RFC 3261's ten (section 20), then Event (RFC 6665 7.3) and Session-Expires (RFC 4028 4)
        const std::pair<std::string_view, char> forms[] = {
            {"Call-ID", 'i'}, {"Contact", 'm'}, {"Content-Encoding", 'e'}, {"Content-Length", 'l'}, {"Content-Type", 'c'}, {"From", 'f'},
            {"Subject", 's'}, {"Supported", 'k'}, {"To", 't'}, {"Via", 'v'}, {"Event", 'o'}, {"Session-Expires", 'x'},
        };
        // every letter against the header names below — those imsd reads, and the three of the RFC's ten it does not: the twelve pairs match, nothing else does
        {
            const std::string_view names[] = {"Call-ID", "CSeq", "To", "From", "Via", "Contact", "Record-Route", "P-Associated-URI", "Session-Expires", "Require", "P-Asserted-Identity", "Subscription-State", "Service-Route", "Security-Server", "RSeq", "Retry-After", "Reason", "Path", "In-Reply-To", "Expires", "Event", "Content-Type", "Content-Length", "Warning", "Server", "Content-Encoding", "Subject", "Supported"};
            int pairs = 0;
            bool onlyThose = true;
            for (char letter = 'a'; letter <= 'z'; letter++)
                for (std::string_view name : names) {
                    const bool found = Header(std::format("OPTIONS sip:a@b SIP/2.0\r\n{}: v\r\n\r\n", letter), name).has_value();
                    const bool paired = std::ranges::any_of(forms, [&](const auto& form) { return form.first == name && form.second == letter; });
                    if (found) pairs++;
                    if (found != paired) onlyThose = false;
                }
            Check(pairs == 12 && onlyThose, "of the letters a to z against the header names listed, the twelve pairs are compact forms and no other letter is taken for a name");
        }
        for (const auto& [name, letter] : forms) {
            const std::string lower = std::format("OPTIONS sip:a@b SIP/2.0\r\n{}: value-{}\r\n\r\n", letter, letter);
            const std::string upper = std::format("OPTIONS sip:a@b SIP/2.0\r\n{}: value-{}\r\n\r\n", static_cast<char>(letter - 'a' + 'A'), letter);
            const std::string expect = std::format("value-{}", letter);
            Check(Header(lower, name) == expect, std::format("Header: `{}:` is read as {}", letter, name));
            Check(Header(upper, name) == expect, std::format("Header: the compact form of {} in upper case is read too", name));
            Check(Headers(lower, name) == std::vector<std::string_view>{expect}, std::format("Headers: `{}:` is a row of {}", letter, name));
            // no other name of the twelve takes that line
            for (const auto& [other, otherLetter] : forms)
                if (other != name) Check(!Header(lower, other).has_value(), std::format("Header: `{}:` is no {}", letter, other));
        }
        // a name with no compact form is found under its long form only
        Check(!Header("NOTIFY sip:a@b SIP/2.0\r\nr: <sip:x>\r\ns: active\r\n\r\n", "Record-Route").has_value() && !Header("NOTIFY sip:a@b SIP/2.0\r\nr: <sip:x>\r\ns: active\r\n\r\n", "Subscription-State").has_value(), "Header: a name that has no compact form is not found under a letter");
        // both forms in one message, in the order they stand (7.3.3: a name MAY appear in both forms)
        const std::string mixed = "MESSAGE sip:a@b SIP/2.0\r\nVia: one\r\nv: two\r\nV: three\r\nVia: four\r\ni: c1@h\r\n\r\n";
        Check(Headers(mixed, "Via") == std::vector<std::string_view>{"one", "two", "three", "four"} && Header(mixed, "Via") == "one" && Header(mixed, "Call-ID") == "c1@h", "Headers: long and compact rows of one name are one list, in order");
        // asked for in another case, the compact form is found all the same; a longer name that begins with a long form has none
        Check(Header(mixed, "call-id") == "c1@h" && Header(mixed, "CALL-ID") == "c1@h" && Headers(mixed, "VIA").size() == 4, "Header: the name asked for in lower or upper case finds its compact form");
        Check(!Header(mixed, "Via-Info").has_value() && !Header(mixed, "Call-ID-Extra").has_value(), "Header: a name that only begins with one that has a compact form has none");
        // a longer name that begins with the letter is not the compact form
        Check(!Header("MESSAGE sip:a@b SIP/2.0\r\nTimestamp: 54\r\nVersion: 1\r\n\r\n", "To").has_value() && !Header("MESSAGE sip:a@b SIP/2.0\r\nTimestamp: 54\r\nVersion: 1\r\n\r\n", "Via").has_value(), "Header: a name that only begins with a compact letter is not that header");
    }

    // ---- white space before the colon (RFC 3261 7.3.1, 25.1 HCOLON)
    {
        // 7.3.1's four equivalent spellings
        for (std::string_view line : {"Subject:            lunch", "Subject      :      lunch", "Subject            :lunch", "Subject: lunch"})
            Check(Header(std::format("MESSAGE sip:a@b SIP/2.0\r\n{}\r\n\r\n", line), "Subject") == "lunch", std::format("Header: `{}` reads as lunch", line));
        Check(Header("MESSAGE sip:a@b SIP/2.0\r\nCall-ID\t: c2@h\r\ni \t : c3@h\r\n\r\n", "Call-ID") == "c2@h" && Headers("MESSAGE sip:a@b SIP/2.0\r\nCall-ID\t: c2@h\r\ni \t : c3@h\r\n\r\n", "Call-ID").size() == 2, "Header: a tab or spaces before the colon, after the long or the compact form");
        Check(!Header("MESSAGE sip:a@b SIP/2.0\r\nTo be: or not\r\nt x: y\r\n\r\n", "To").has_value(), "Header: a word between the name and the colon is another field name");
        Check(Header("X-Empty :\r\nX-Real: v\r\n\r\n", "X-Empty") == "" && !Header("X-Last :", "X-Last").has_value(), "a bare header with a space before its colon matches with an empty value; one that ends the buffer does not");
        // a name, or a name and white space, that ends the text is no header — also where a colon stands in the bytes right after the text
        Check(!Header("A: 1\r\nTo", "To").has_value() && !Header("A: 1\r\nTo \t", "To").has_value() && !Header("A: 1\r\nt", "To").has_value(), "a name that ends the text, with or without white space after it, is no header");
        Check(!Header(std::string_view("A: 1\r\nTo:v").substr(0, 8), "To").has_value() && !Header(std::string_view("A: 1\r\nTo \t:v").substr(0, 10), "To").has_value(), "nor is it where a colon follows in the bytes past the text's end");
    }

    // ---- GrantedExpires
    Check(GrantedExpires(Resp200) == 600000, "GrantedExpires from Contact expires=");
    Check(GrantedExpires("SIP/2.0 200 OK\r\nExpires: 3600\r\n\r\n") == 3600, "GrantedExpires falls back to Expires");
    Check(!GrantedExpires("SIP/2.0 200 OK\r\nExpires: abc\r\n\r\n").has_value(), "non-numeric Expires -> nullopt");
    Check(!GrantedExpires("SIP/2.0 200 OK\r\n\r\n").has_value(), "no lifetime -> nullopt");
    Check(GrantedExpires("SIP/2.0 200 OK\r\n" "Contact: <sip:a@b>\r\n" "Contact: <sip:c@d>;expires=7200\r\n\r\n") == 7200, "GrantedExpires scans all Contacts");

    // ---- FrameBuffer
    {
        FrameBuffer fb;
        fb.Append(Resp200);
        auto m = fb.TryExtract();
        Check(m == Resp200, "whole message extracts intact");
        Check(!fb.TryExtract().has_value(), "buffer empty after extract");
    }
    {
        // split mid-header and mid-body
        std::string body = "v=0\r\no=- 1 1 IN IP6 ::1\r\n";
        std::string msg = std::format("SIP/2.0 200 OK\r\nContent-Length: {}\r\n\r\n{}", body.size(), body);
        FrameBuffer fb;
        fb.Append(msg.substr(0, 20));
        Check(!fb.TryExtract().has_value(), "incomplete head -> nullopt");
        fb.Append(msg.substr(20, msg.size() - 20 - 5));
        Check(!fb.TryExtract().has_value(), "incomplete body -> nullopt");
        fb.Append(msg.substr(msg.size() - 5));
        Check(fb.TryExtract() == msg, "split message reassembles");
    }
    {
        // leading CRLF keepalive pongs are discarded (RFC 5626)
        FrameBuffer fb;
        fb.Append("\r\n\r\n");
        Check(!fb.TryExtract().has_value(), "pure keepalive -> nullopt");
        Check(fb.Size() == 0, "keepalive bytes discarded");
        fb.Append("\r\n");
        fb.Append(Resp200);
        Check(fb.TryExtract() == Resp200, "message after keepalive extracts");
    }
    {
        // two pipelined messages come out one at a time, in order
        std::string first = "SIP/2.0 100 Trying\r\nContent-Length: 0\r\n\r\n";
        FrameBuffer fb;
        fb.Append(first + Resp200);
        Check(fb.TryExtract() == first, "pipelined: first message");
        Check(fb.TryExtract() == Resp200, "pipelined: second message");
        Check(!fb.TryExtract().has_value(), "pipelined: then empty");
    }
    {
        // missing Content-Length counts as 0
        std::string msg = "SIP/2.0 200 OK\r\nCall-ID: x\r\n\r\n";
        FrameBuffer fb;
        fb.Append(std::format("{}LEFTOVER", msg));
        Check(fb.TryExtract() == msg, "no Content-Length -> body length 0");
        Check(fb.Size() == 8, "trailing bytes stay buffered");
    }
    {
        // the Content-Length is read as a number: zeros before it do not count, and one too long to be a length is no zero
        const std::string head = "SIP/2.0 200 OK\r\nCall-ID: x\r\n";
        FrameBuffer fb;
        fb.Append(head + "Content-Length: 00000000005\r\n\r\nhello" + head + "Content-Length: 000\r\n\r\n" + head + "Content-Length: x\r\n\r\n");
        Check(fb.TryExtract() == head + "Content-Length: 00000000005\r\n\r\nhello", "a Content-Length of 5 written with ten zeros before it frames a body of five bytes");
        Check(fb.TryExtract() == head + "Content-Length: 000\r\n\r\n" && fb.TryExtract() == head + "Content-Length: x\r\n\r\n" && fb.Size() == 0, "zero in three digits is zero, and a value without a digit counts as none");
        fb.Append(head + "Content-Length: 18446744073709551616\r\n\r\nhello");
        Check(!fb.TryExtract().has_value() && fb.Size() > 0, "a Content-Length past any number that fits is not read as zero: the body is waited for");
    }
    {
        // the body's length under the compact name (RFC 3261 7.3.3), and with a space before the colon (7.3.1)
        const std::string compact = "MESSAGE sip:a@b SIP/2.0\r\ni: c1@h\r\nl: 5\r\n\r\nhello";
        const std::string spaced = "MESSAGE sip:a@b SIP/2.0\r\nCall-ID: c2@h\r\nContent-Length : 3\r\n\r\nabc";
        FrameBuffer fb;
        fb.Append(compact + spaced + Resp200);
        Check(fb.TryExtract() == compact, "`l: 5` frames a body of five bytes");
        Check(fb.TryExtract() == spaced, "`Content-Length : 3` frames a body of three");
        Check(fb.TryExtract() == Resp200 && !fb.TryExtract().has_value(), "the message after them starts where their bodies end");
        fb.Append(compact.substr(0, compact.size() - 2));
        Check(!fb.TryExtract().has_value(), "a body shorter than `l:` says is waited for");
    }

    // ---- CallerId: P-Asserted-Identity preferred, From fallback
    {
        std::string inv =
            "INVITE sip:me SIP/2.0\r\n"
            "From: \"Someone\" <sip:+31687654321@ims.example;user=phone>;tag=f\r\n"
            "P-Asserted-Identity: <tel:+31612345678>\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(CallerId(inv) == "+31612345678", "tel: P-Asserted-Identity wins");
    }
    {
        std::string inv =
            "INVITE sip:me SIP/2.0\r\n"
            "P-Asserted-Identity: <sip:+31612345678@ims.example;user=phone>\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(CallerId(inv) == "+31612345678", "sip: identity yields the user part");
    }
    {
        std::string inv =
            "INVITE sip:me SIP/2.0\r\n"
            "From: <sip:+31687654321@ims.example;user=phone>;tag=f\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(CallerId(inv) == "+31687654321", "From fallback without P-Asserted-Identity");
    }
    {
        std::string inv =
            "INVITE sip:me SIP/2.0\r\n"
            "From: <sip:anonymous@anonymous.invalid>;tag=f\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(CallerId(inv) == "anonymous", "anonymous caller passes through");
    }
    {
        std::string inv =
            "INVITE sip:me SIP/2.0\r\n"
            "From: tel:+31600000001;tag=f\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(CallerId(inv) == "+31600000001", "bare (bracketless) tel URI");
        Check(CallerId("INVITE sip:me SIP/2.0\r\nContent-Length: 0\r\n\r\n").empty(), "no identity headers -> empty");
    }

    // ---- the readers above under compact names
    {
        Check(CallerId("INVITE sip:me SIP/2.0\r\nf: <sip:+31687654321@ims.example;user=phone>;tag=f\r\nl: 0\r\n\r\n") == "+31687654321", "CallerId: a From that comes as `f:`");
        Check(HeaderUri("MESSAGE sip:me SIP/2.0\r\nf: \"GW\" <sip:ipsmgw@ims.example>;tag=f\r\nl: 0\r\n\r\n", "From") == "sip:ipsmgw@ims.example", "HeaderUri: a From that comes as `f:`");
        Check(GrantedExpires("SIP/2.0 200 OK\r\nm: <sip:a@b>;expires=7200\r\n\r\n") == 7200, "GrantedExpires: a Contact that comes as `m:`");
        Check(ViaResponsePort("UPDATE sip:me SIP/2.0\r\nv: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKx\r\nl: 0\r\n\r\n") == 6000, "ViaResponsePort: a Via that comes as `v:`");
    }

    // ---- ViaResponsePort: RFC 3261 18.2.2 UDP response routing
    {
        std::string upd =
            "UPDATE sip:me SIP/2.0\r\n"
            "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKx;_aluscr_\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(ViaResponsePort(upd) == 6000, "v6 sent-by port extracted");
        std::string rp =
            "UPDATE sip:me SIP/2.0\r\n"
            "Via: SIP/2.0/UDP [2001:db8::105]:6000;rport;branch=z9hG4bKx\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(!ViaResponsePort(rp).has_value(), "rport -> symmetric (nullopt)");
        std::string v4 =
            "UPDATE sip:me SIP/2.0\r\n"
            "Via: SIP/2.0/UDP 192.0.2.1:5062;branch=z9hG4bKx\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(ViaResponsePort(v4) == 5062, "v4 sent-by port extracted");
        std::string np =
            "UPDATE sip:me SIP/2.0\r\n"
            "Via: SIP/2.0/UDP [2001:db8::105];branch=z9hG4bKx\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(!ViaResponsePort(np).has_value(), "portless v6 sent-by -> nullopt");
        Check(!ViaResponsePort("UPDATE sip:me SIP/2.0\r\n\r\n").has_value(), "no Via -> nullopt");
        // rport is a parameter by its name (RFC 3581), in any case (RFC 3261 7.3.1)
        const std::string top = "SIP/2.0/UDP [2001:db8::105]:6000";
        auto row = [](std::string_view value) { return std::format("BYE sip:me SIP/2.0\r\nVia: {}\r\nContent-Length: 0\r\n\r\n", value); };
        Check(!ViaResponsePort(row(top + ";RPort;branch=z9hG4bKp")).has_value(), "rport in another case");
        Check(!ViaResponsePort(row(top + " ; rport ;branch=z9hG4bKp")).has_value(), "rport with white space around it");
        Check(!ViaResponsePort(row(top + ";rport=6001;branch=z9hG4bKp")).has_value(), "rport that came with a value");
        Check(ViaResponsePort(row(top + ";branch=z9hG4bKrport;xrport;rportx=1")) == 6000, "those letters in a value or in a longer name are no rport");
        Check(ViaResponsePort(row(top + ";x=\"a;rport;b\";branch=z9hG4bKp")) == 6000, "nor between semicolons in a quoted string");
        Check(!ViaResponsePort(row(top + ";x=\"a;b\";rport")).has_value(), "a quoted string ends at its closing quote");
        Check(ViaResponsePort(row(top + ";x=\"a\\\";rport;b\"")) == 6000, "and a quoted pair in it does not close it");
        Check(!ViaResponsePort(row(top + ";x=\"a\\\\\";rport")).has_value(), "the quote behind an escaped backslash does");
        // a row that holds a list (RFC 3261 7.3.1): the top value alone speaks
        const std::string next = "SIP/2.0/UDP [2001:db8::9]:5060";
        Check(ViaResponsePort(row(top + ";branch=z9hG4bKp, " + next + ";branch=z9hG4bKs;rport=5060")) == 6000, "a list on one line: the top value's port, a later value's rport not counted");
        auto folded = DatagramMessage(row(top + ";branch=z9hG4bKp,\r\n " + next + ";branch=z9hG4bKs;rport=5060"));
        Check(folded && ViaResponsePort(*folded) == 6000, "the same list folded after its comma, as the datagram framer hands it on");
        Check(!ViaResponsePort(row(top + ";rport;branch=z9hG4bKp, " + next + ";branch=z9hG4bKs")).has_value(), "the top value's own rport counts");
        Check(!ViaResponsePort(row(top + ";branch=z9hG4bKp;rport, " + next + ";branch=z9hG4bKs")).has_value(), "also where it stands last before the comma");
        Check(ViaResponsePort(row(top + ", " + next + ";branch=z9hG4bKs")) == 6000, "a top value without parameters: its own port, not the next value's");
        Check(!ViaResponsePort(row(top + ";x=\"a,b\";rport, " + next)).has_value(), "a comma in a quoted string does not end the top value");
        Check(ViaResponsePort(row(top + ";x=\"a,b\";branch=z9hG4bKp, " + next + ";rport=5060")) == 6000, "the comma behind that string's closing quote does");
    }

    // ---- DatagramMessage (one UDP datagram = one message, RFC 3261 18.3)
    {
        std::string why;
        Check(!DatagramMessage("\r\n", &why).has_value() && why.empty(), "CRLF-only datagram is a pong, not a message, no problem");
        Check(!DatagramMessage("\r\n\r\n\r\n").has_value(), "CRLFCRLF-only datagram is a pong");
        std::string hdr = "SIP/2.0 200 OK\r\nCall-ID: a\r\n";
        auto m0 = DatagramMessage(hdr + "Content-Length: 0\r\n\r\n");
        Check(m0 && *m0 == hdr + "Content-Length: 0\r\n\r\n", "Content-Length 0, no body: whole datagram");
        auto m1 = DatagramMessage(hdr + "Content-Length: 4\r\n\r\nv=0\nJUNK");
        Check(m1 && *m1 == hdr + "Content-Length: 4\r\n\r\nv=0\n", "Content-Length that fits truncates the body");
        why.clear();
        Check(!DatagramMessage(hdr + "Content-Length: 40\r\n\r\nv=0\n", &why).has_value() && why.contains("truncated"), "Content-Length larger than the datagram: discarded, problem set");
        auto m2 = DatagramMessage("\r\n" + hdr + "\r\nv=0\n");
        Check(m2 && *m2 == hdr + "\r\nv=0\n", "no Content-Length: body is the rest of the datagram, leading CRLF stripped");
        why.clear();
        Check(!DatagramMessage("SIP/2.0 200 OK\r\nCall-ID: a\r\n", &why).has_value() && why.contains("terminator"), "no header terminator: discarded, problem set");
        auto m3 = DatagramMessage(hdr + "X-Note: Content-Length: 99\r\n\r\nv=0\n");
        Check(m3 && *m3 == hdr + "X-Note: Content-Length: 99\r\n\r\nv=0\n", "a header name inside a value does not match");
        auto m4 = DatagramMessage(hdr + "Content-Length: 99999999999999999999\r\n\r\nv=0\n", &why);
        Check(!m4.has_value(), "absurd Content-Length: discarded, no overflow");
        why.clear();
        Check(!DatagramMessage(hdr + "Content-Length: 18446744073709551616\r\n\r\nv=0\n", &why).has_value() && why.contains("truncated"), "nor is one that would wrap to zero: discarded as truncated");
        Check(DatagramMessage(hdr + "Content-Length: 00000000004\r\n\r\nv=0\nJUNK") == hdr + "Content-Length: 00000000004\r\n\r\nv=0\n", "a Content-Length of 4 written with ten zeros before it cuts the body at four bytes");
        Check(DatagramMessage(hdr + "Content-Length: x4\r\n\r\nv=0\nJUNK") == hdr + "Content-Length: x4\r\n\r\nv=0\nJUNK", "a Content-Length that begins with no digit: the body is the rest of the datagram");
        auto m5 = DatagramMessage(hdr + "l: 4\r\n\r\nv=0\nJUNK");
        Check(m5 && *m5 == hdr + "l: 4\r\n\r\nv=0\n", "`l:` that fits truncates the body like Content-Length");
        why.clear();
        Check(!DatagramMessage(hdr + "L : 40\r\n\r\nv=0\n", &why).has_value() && why.contains("truncated"), "`L :` larger than the datagram: discarded, problem set");
    }

    // ---- CutShortRequest (a request whose datagram ends before its body does: the header section its 400 is built from, RFC 3261 18.3)
    {
        const std::string req = "MESSAGE sip:a@example.net SIP/2.0\r\nVia: SIP/2.0/UDP [2001:db8::2]:6000;branch=z9hG4bK1\r\nCall-ID: c\r\nCSeq: 7 MESSAGE\r\n";
        Check(CutShortRequest(req + "Content-Length: 9\r\n\r\nhello") == req + "Content-Length: 9\r\n\r\n", "a request with five body bytes of nine: its header section and the empty line, no body");
        Check(CutShortRequest("\r\n\r\n" + req + "l: 6\r\n\r\nhello") == req + "l: 6\r\n\r\n", "line breaks before it are no part of it, and the length is found under its compact form");
        Check(CutShortRequest(req + "Content-Length: 0006\r\n\r\nhello").has_value(), "zeros before the length are no part of the number");
        Check(!CutShortRequest(req + "Content-Length: 5\r\n\r\nhello") && !CutShortRequest(req + "Content-Length: 4\r\n\r\nhello"), "a body that is all there, with or without bytes after it: none");
        Check(!CutShortRequest(req + "\r\nhello") && !CutShortRequest(req + "Content-Length: x9\r\n\r\nhello"), "no Content-Length, or one that begins with no digit: none (the body is the rest of the datagram)");
        Check(!CutShortRequest(req + "Content-Length: 9\r\n") && !CutShortRequest("\r\n\r\n") && !CutShortRequest(""), "no end of headers, line breaks alone, no bytes: none");
        Check(!CutShortRequest("SIP/2.0 200 OK\r\nCall-ID: c\r\nContent-Length: 9\r\n\r\nhello") && !CutShortRequest("sip/2.0 200 OK\r\nCall-ID: c\r\nContent-Length: 9\r\n\r\nhello"), "a response cut short: none (it is discarded), its version in upper or in lower case");
        Check(!CutShortRequest("SIP/2.0 200 SIP/2.0\r\nContent-Length: 9\r\n\r\nhello") && !CutShortRequest("sip/2.0 200 sip/2.0\r\nContent-Length: 9\r\n\r\nhello"), "nor is a status line a request's first line because its phrase ends like a version");
        Check(CutShortRequest("MESSAGE sip:a@example.net sip/2.0\r\nContent-Length: 9\r\n\r\nhello").has_value(), "a request whose version is in lower case is a request");
        Check(!CutShortRequest("MESSAGE sip:a@example.net SIP/2.01\r\nContent-Length: 9\r\n\r\nhello"), "a first line that ends in more than the version: none");
        Check(!CutShortRequest("MESSAGE sip:a@example.net SIP/3.0\r\nContent-Length: 9\r\n\r\nhello") && !CutShortRequest("MESSAGE sip:a@example.net bar1234\r\nContent-Length: 9\r\n\r\nhello"), "nor one that ends in another version, or in seven other bytes");
        Check(!CutShortRequest("l:9\r\n\r\n") && !CutShortRequest("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nhello"), "bytes that are no SIP, a Content-Length larger than what follows among them: none");
        Check(!CutShortRequest("ACK sip:a@example.net SIP/2.0\r\nCall-ID: c\r\nContent-Length: 9\r\n\r\nhello"), "an ACK cut short: none");
        Check(!CutShortRequest("CANCEL sip:a@example.net SIP/2.0\r\nCall-ID: c\r\nContent-Length: 9\r\n\r\nhello"), "a CANCEL cut short: none");
        Check(CutShortRequest("ACKNOWLEDGE sip:a@example.net SIP/2.0\r\nContent-Length: 9\r\n\r\nhello").has_value() && CutShortRequest("ack sip:a@example.net SIP/2.0\r\nContent-Length: 9\r\n\r\nhello").has_value(), "a method that begins with ACK, or spells it in other letter case, is no ACK");
        Check(CutShortRequest("CANCELLED sip:a@example.net SIP/2.0\r\nContent-Length: 9\r\n\r\nhello").has_value() && CutShortRequest("cancel sip:a@example.net SIP/2.0\r\nContent-Length: 9\r\n\r\nhello").has_value(), "nor is one that begins with CANCEL, or spells it in other letter case, a CANCEL");
        // the two agree on what is cut short: the same bytes skipped, the same length read, the same count of body bytes
        for (std::string_view tail : {"Content-Length: 9\r\n\r\nhello", "Content-Length: 5\r\n\r\nhello", "Content-Length: 4\r\n\r\nhello", "\r\nhello", "Content-Length: 9\r\n"}) {
            std::string why;
            const bool truncated = !DatagramMessage(req + std::string(tail), &why).has_value() && why.contains("truncated");
            Check(CutShortRequest(req + std::string(tail)).has_value() == truncated, std::format("a MESSAGE's header section comes exactly where DatagramMessage calls its datagram truncated ({:?})", tail));
        }
    }

    // ---- Unfolded, and the framers that use it (RFC 3261 7.3.1: a line begun with a space or a tab goes on with the line before it)
    {
        Check(Unfolded("Subject: I know you're there,\r\n         pick up the phone\r\n         and talk to me!") == "Subject: I know you're there, pick up the phone and talk to me!", "7.3.1's own example: each line break and the white space after it are one space");
        Check(Unfolded("A: 1\r\n\t2") == "A: 1 2" && Unfolded("A: 1\r\n \t 2") == "A: 1 2", "a tab begins a continuation as a space does, and a run of them is one space");
        Check(Unfolded("A:\r\n 1") == "A: 1", "a value that begins on the next line");
        Check(Unfolded("A: 1  \r\n 2") == "A: 1   2", "white space before the line break is kept");
        Check(Unfolded("A: 1\n 2") == "A: 1 2", "a bare LF folds as a CRLF does");
        Check(Unfolded("A: 1\r\nB: 2\r\n") == "A: 1\r\nB: 2\r\n", "a line break that no white space follows is kept");
        Check(Unfolded("A: 1\r\n") == "A: 1\r\n" && Unfolded("A: 1\n") == "A: 1\n" && Unfolded("\n") == "\n" && Unfolded("").empty(), "a line break that ends the text is kept");
        Check(Unfolded("A: 1\r\n \r\n 2") == "A: 1  2", "a continuation line of white space alone");
        Check(Unfolded("A: 1\r 2") == "A: 1\r 2", "a CR alone is no line break");
        Check(Unfolded("A: 1\r\n ") == "A: 1 " && Unfolded("A: 1\r\n \t") == "A: 1 ", "white space after a line break that ends the text is that one space");
        Check(Unfolded("\n 1") == " 1" && Unfolded("\r\n\t1") == " 1", "a text that begins with a fold");
        // a 401 whose WWW-Authenticate goes over four lines, its nonce on the second
        const std::string folded401 =
            "SIP/2.0 401 Unauthorized\r\n"
            "Call-ID: f1@host\r\n"
            "CSeq: 1\r\n REGISTER\r\n"
            "WWW-Authenticate: Digest realm=\"ims.example\",\r\n"
            "   nonce=\"bm9uY2U=\",\r\n"
            "   algorithm=AKAv1-MD5,\r\n"
            "   qop=\"auth\"\r\n"
            "Content-Length:\r\n"
            "\t5\r\n\r\n";
        const std::string body = "a\r\n b";   // a body line that begins with a space is no fold
        const std::string unfolded401 =
            "SIP/2.0 401 Unauthorized\r\n"
            "Call-ID: f1@host\r\n"
            "CSeq: 1 REGISTER\r\n"
            "WWW-Authenticate: Digest realm=\"ims.example\", nonce=\"bm9uY2U=\", algorithm=AKAv1-MD5, qop=\"auth\"\r\n"
            "Content-Length: 5\r\n\r\n";
        FrameBuffer fb;
        fb.Append(folded401 + body + Resp200);
        auto m = fb.TryExtract();
        Check(m == unfolded401 + body, "the stream framer hands a message out with its header section unfolded and its body as it came");
        Check(m && Header(*m, "WWW-Authenticate") == "Digest realm=\"ims.example\", nonce=\"bm9uY2U=\", algorithm=AKAv1-MD5, qop=\"auth\"", "a folded WWW-Authenticate is read whole");
        Check(m && ResponseOf(*m, "f1@host", "1 REGISTER"), "a CSeq folded between its number and its method is the transaction's");
        Check(fb.TryExtract() == Resp200 && !fb.TryExtract().has_value(), "a folded Content-Length frames the body: the next message starts after it");
        fb.Append(folded401 + body.substr(0, 3));
        Check(!fb.TryExtract().has_value(), "a body shorter than a folded Content-Length says is waited for");
        fb.Append(body.substr(3));
        Check(fb.TryExtract() == unfolded401 + body, "and taken once it is whole");
        std::string why;
        Check(DatagramMessage(folded401 + body + "JUNK", &why) == unfolded401 + body && why.empty(), "the datagram framer does the same, and cuts at a folded Content-Length");
        Check(!DatagramMessage(folded401 + "a\r\n ", &why).has_value() && why.contains("truncated"), "a datagram shorter than its folded Content-Length: discarded, problem set");
        Check(DatagramMessage("SIP/2.0 200 OK\r\nCall-ID:\r\n a\r\n\r\nv=0\r\n b") == "SIP/2.0 200 OK\r\nCall-ID: a\r\n\r\nv=0\r\n b", "no Content-Length: the header section unfolded, the rest of the datagram the body as it came");
        Check(CutShortRequest("MESSAGE sip:a@example.net SIP/2.0\r\nVia: SIP/2.0/UDP\r\n [2001:db8::2]:6000\r\nContent-Length:\r\n\t9\r\n\r\nhello") == "MESSAGE sip:a@example.net SIP/2.0\r\nVia: SIP/2.0/UDP [2001:db8::2]:6000\r\nContent-Length: 9\r\n\r\n", "a request cut short of a folded Content-Length: its header section unfolded, for the 400");
    }

    // ---- MinSe (the smallest session interval a 422 names, RFC 4028 5, 6)
    {
        auto r422 = [](std::string_view line) {
            return std::format("SIP/2.0 422 Session Interval Too Small\r\nVia: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKx\r\n{}Content-Length: 0\r\n\r\n", line);
        };
        Check(MinSe(r422("Min-SE: 3600\r\n")) == 3600, "Min-SE read");
        Check(MinSe(r422("min-se:  0090 ;x=1\r\n")) == 90, "Min-SE: any case of the name, spaces, zeros before the number, a parameter after it");
        Check(MinSe(r422("Min-SE: 999999999\r\n")) == 999999999, "Min-SE of nine digits read");
        Check(MinSe(r422("Min-SE: 0000000090\r\n")) == 90, "zeros before the number are no digits of it: ten characters, the number 90");
        Check(MinSe(r422("Min-SE: 0\r\n")) == 0, "Min-SE of zero read as zero");
        Check(!MinSe(r422("")), "no Min-SE header: none");
        Check(!MinSe(r422("Min-SE: soon\r\n")) && !MinSe(r422("Min-SE: -90\r\n")) && !MinSe(r422("Min-SE:\r\n")), "Min-SE that begins with no digit: none");
        Check(!MinSe(r422("Min-SE: 1000000000\r\n")) && !MinSe(r422("Min-SE: 99999999999999999999\r\n")), "Min-SE of more than nine digits: none");
        Check(!MinSe(r422("Session-Expires: 3600\r\n")), "a Session-Expires is no Min-SE");
    }

    // ---- RetryAfter / RefusalSummary (what a refused final is logged as)
    {
        std::string r503 =
            "SIP/2.0 503 Service Unavailable\r\n"
            "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKx\r\n"
            "Retry-After: 120\r\n"
            "Warning: 399 pcscf1.example \"S-CSCF unreachable\"\r\n"
            "Server: Mavenir-P-CSCF/4.2\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(RetryAfter(r503) == 120, "Retry-After parsed");
        Check(RefusalSummary(r503) == "503 Service Unavailable; Retry-After: 120; Warning: 399 pcscf1.example \"S-CSCF unreachable\"; Server: Mavenir-P-CSCF/4.2", "summary: status line + reason headers in order");
        std::string r500 =
            "SIP/2.0 500 Server Internal Error\r\n"
            "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKx\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(!RetryAfter(r500).has_value(), "no Retry-After -> nullopt");
        Check(RefusalSummary(r500) == "500 Server Internal Error", "summary without reason headers is the status line");
        std::string two =
            "SIP/2.0 403 Forbidden\r\n"
            "Reason: Q.850;cause=21;text=\"Call rejected\"\r\n"
            "Reason: SIP;cause=403\r\n"
            "Retry-After: soon\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(!RetryAfter(two).has_value(), "non-numeric Retry-After -> nullopt");
        Check(RefusalSummary(two) == "403 Forbidden; Retry-After: soon; Reason: Q.850;cause=21;text=\"Call rejected\"; Reason: SIP;cause=403", "every instance of a reason header is kept");
        Check(RefusalSummary("NOTIFY sip:x SIP/2.0\r\nEvent: reg\r\n\r\n") == "NOTIFY sip:x SIP/2.0", "a request summarises to its request line");
        Check(RefusalSummary("") == "", "empty message -> empty summary");
    }

    // ---- ResponseOf (which datagram a REGISTER wait may judge)
    {
        Check(ResponseOf(Resp200, "12345@host", "2 REGISTER"), "the transaction's own final");
        Check(!ResponseOf(Resp200, "12345@host", "1 REGISTER"), "another CSeq is not it");
        std::string stale =
            "SIP/2.0 408 Request Timeout\r\n"
            "Via: SIP/2.0/UDP [2001:db8::db43]:5060;branch=z9hG4bKa;rport=5060\r\n"
            "Call-ID: earlier@[2001:db8::db43]\r\n"
            "CSeq: 1 REGISTER\r\n"
            "Content-Length: 0\r\n\r\n";
        Check(!ResponseOf(stale, "12345@host", "1 REGISTER"), "an earlier attempt's late final is not it");
        Check(ResponseOf(stale, "earlier@[2001:db8::db43]", "1 REGISTER"), "matched by Call-ID and CSeq");
        Check(!ResponseOf("NOTIFY sip:x SIP/2.0\r\nCall-ID: 12345@host\r\nCSeq: 2 REGISTER\r\n\r\n", "12345@host", "2 REGISTER"), "a request is never a response");
        Check(!ResponseOf("", "12345@host", "2 REGISTER"), "nothing is not it");
        Check(ResponseOf("SIP/2.0 202 Accepted\r\nv: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKx\r\ni: 12345@host\r\nCSeq: 1 MESSAGE\r\nl: 0\r\n\r\n", "12345@host", "1 MESSAGE"), "a final whose Call-ID comes as `i:` is the transaction's");
        // a provisional of the transaction is its response too: both REGISTER waits start over on one
        Check(ResponseOf("SIP/2.0 100 Trying\r\nCall-ID: 12345@host\r\nCSeq: 2 REGISTER\r\nContent-Length: 0\r\n\r\n", "12345@host", "2 REGISTER"), "the transaction's 100 Trying is its response");
        // the CSeq as its number and its method (RFC 3261 20.16: equal "if the sequence number and the request method are identical"; 25.1: 1*DIGIT LWS Method), whatever spaces or tabs part them
        auto finalWith = [](std::string_view cseq) { return std::format("SIP/2.0 202 Accepted\r\nCall-ID: 12345@host\r\nCSeq: {}\r\nContent-Length: 0\r\n\r\n", cseq); };
        Check(ResponseOf(finalWith("1  MESSAGE"), "12345@host", "1 MESSAGE"), "two spaces between the CSeq's number and its method: the transaction's");
        Check(ResponseOf(finalWith("1\tMESSAGE"), "12345@host", "1 MESSAGE"), "a tab between them: the transaction's");
        Check(ResponseOf(finalWith("1 \t MESSAGE"), "12345@host", "1 MESSAGE"), "spaces and a tab between them: the transaction's");
        Check(ResponseOf(finalWith("01 MESSAGE"), "12345@host", "1 MESSAGE") && ResponseOf(finalWith("1 MESSAGE"), "12345@host", "001 MESSAGE"), "zeros before the number do not make it another");
        Check(ResponseOf(finalWith("0 MESSAGE"), "12345@host", "00 MESSAGE") && !ResponseOf(finalWith("10 MESSAGE"), "12345@host", "1 MESSAGE"), "zero is zero however long, and a zero after the number counts");
        Check(ResponseOf(finalWith("1 MESSAGE"), "12345@host", " 1 MESSAGE "), "white space around the CSeq asked for is no part of it");
        Check(!ResponseOf(finalWith("11 MESSAGE"), "12345@host", "1 MESSAGE") && !ResponseOf(finalWith("1 MESSAGE"), "12345@host", "11 MESSAGE"), "another number that begins alike is not it");
        Check(!ResponseOf(finalWith("1 MESSAGES"), "12345@host", "1 MESSAGE") && !ResponseOf(finalWith("1 MESSAG"), "12345@host", "1 MESSAGE"), "another method that begins alike is not it");
        Check(!ResponseOf(finalWith("1 message"), "12345@host", "1 MESSAGE"), "a method is a case-sensitive token");
        Check(!ResponseOf(finalWith("1MESSAGE"), "12345@host", "1 MESSAGE"), "no white space between number and method: not a CSeq");
        Check(!ResponseOf(finalWith("1 "), "12345@host", "1 MESSAGE") && !ResponseOf(finalWith("1"), "12345@host", "1 MESSAGE"), "a CSeq without a method is not it");
        Check(!ResponseOf(finalWith("MESSAGE"), "12345@host", "1 MESSAGE") && !ResponseOf(finalWith(" MESSAGE"), "12345@host", "1 MESSAGE"), "a CSeq without a number is not it");
        Check(!ResponseOf("SIP/2.0 202 Accepted\r\nCall-ID: 12345@host\r\nContent-Length: 0\r\n\r\n", "12345@host", "1 MESSAGE"), "a final without a CSeq is not it");
        Check(!ResponseOf(finalWith("1 MESSAGE"), "12345@host", "MESSAGE"), "asked with a CSeq of another shape: nothing is it");
        Check(!ResponseOf(finalWith("MESSAGE"), "12345@host", "MESSAGE") && !ResponseOf(finalWith("1MESSAGE"), "12345@host", "1MESSAGE"), "two CSeqs of another shape are no match, alike or not");
    }

    // ---- RegInfoContactState: our binding in a reg-event NOTIFY (RFC 3680)
    {
        using S = RegInfoContact::State;
        auto contact = [](std::string_view id, std::string_view state, std::string_view extra, std::string_view user) {
            return std::format(
                "\t\t<contact id=\"{}\" state=\"{}\"{}>\n"
                "\t\t\t<uri>sip:{}@[2001:db8::1]:45062</uri>\n"
                "\t\t\t<unknown-param name=\"+sip.instance\">&quot;&lt;urn:gsma:imei:35999999-000000-1&gt;&quot; </unknown-param>\n"
                "\t\t</contact>\n", id, state, extra, user);
        };
        auto reginfo = [](std::string_view contacts) {
            return std::format(
                "<?xml version=\"1.0\"?>\n"
                "<reginfo xmlns=\"urn:ietf:params:xml:ns:reginfo\" version=\"1\" state=\"full\">\n"
                "\t<registration aor=\"sip:+447700900000@example.net\" id=\"2\" state=\"active\">\n{0}\t</registration>\n"
                "\t<registration aor=\"tel:+447700900000\" id=\"3\" state=\"active\">\n{0}\t</registration>\n"
                "</reginfo>\n", contacts);
        };
        const std::string me = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        const std::string old = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        // the first NOTIFY of a registration: our contact active in both registrations
        auto r0 = RegInfoContactState(reginfo(contact("3", "active", " event=\"created\" expires=\"10800\"", me)), me);
        Check(r0.state == S::Active, "our contact active -> Active");
        // O2 2026-09-24 10:43: the previous registration's contact deactivated by ours, ours created
        std::string both = contact("3", "terminated", " event=\"deactivated\"", old) + contact("4", "active", " event=\"created\" expires=\"10800\"", me);
        auto r1 = RegInfoContactState(reginfo(both), me);
        Check(r1.state == S::Active, "old contact terminated + ours active -> Active (the old one is not ours)");
        auto r1o = RegInfoContactState(reginfo(both), old);
        Check(r1o.state == S::Terminated && r1o.event == "deactivated" && r1o.retryAfter == 0, "seen from the old contact's side: Terminated/deactivated");
        // a network-initiated deregistration of our own binding
        auto r2 = RegInfoContactState(reginfo(contact("4", "terminated", " event=\"probation\" retry-after=\"120\"", me)), me);
        Check(r2.state == S::Terminated && r2.event == "probation" && r2.retryAfter == 120, "probation with retry-after");
        auto r3 = RegInfoContactState(reginfo(contact("4", "terminated", " event=\"rejected\"", me)), me);
        Check(r3.state == S::Terminated && r3.event == "rejected", "rejected");
        // active in one registration of the set beats terminated in another
        std::string mixed =
            "<reginfo version=\"2\" state=\"partial\">\n<registration aor=\"tel:+1\" id=\"3\" state=\"active\">\n" + contact("4", "terminated", " event=\"expired\"", me) +
            "</registration>\n<registration aor=\"sip:+1@x\" id=\"2\" state=\"active\">\n" + contact("4", "active", "", me) + "</registration>\n</reginfo>";
        Check(RegInfoContactState(mixed, me).state == S::Active, "active anywhere in the set -> Active");
        // not ours at all
        auto r4 = RegInfoContactState(reginfo(contact("9", "terminated", " event=\"unregistered\"", old)), me);
        Check(r4.state == S::NotListed && r4.event.empty(), "a document without our contact -> NotListed");
        Check(RegInfoContactState("", me).state == S::NotListed, "empty body -> NotListed");
        Check(RegInfoContactState("<reginfo><registration><contact id=\"1\" state=\"active\"><uri>sip:aaaaaaaa@x</uri></contact>", me).state == S::NotListed, "a user part that is only a prefix of ours does not match");
        Check(RegInfoContactState("<contact state=\"terminated\" event=\"expired\"><uri>sip:" + me + "@h</uri>", me).state == S::Terminated, "an unterminated element still parses");
    }

    // ---- HeaderUri / Body: the party a header names, a message's body
    {
        const std::string m =
            "MESSAGE sip:me@ims SIP/2.0\r\n"
            "P-Asserted-Identity: \"IP-SM-GW\" <sip:ipsmgw@ims.mnc001.mcc001.3gppnetwork.org>\r\n"
            "P-Asserted-Identity: <tel:+31653131313>\r\n"
            "From: sip:bare@ims;tag=x\r\n"
            "To: <>\r\n"
            "Call-ID: c1\r\n"
            "Content-Length: 3\r\n"
            "\r\n"
            "abc";
        Check(imsd::sip::HeaderUri(m, "P-Asserted-Identity") == "sip:ipsmgw@ims.mnc001.mcc001.3gppnetwork.org", "HeaderUri: the first header's bracketed URI, display name dropped");
        Check(imsd::sip::HeaderUri(m, "From") == "sip:bare@ims", "HeaderUri: a bare value up to its parameters");
        Check(!imsd::sip::HeaderUri(m, "To"), "HeaderUri: empty brackets hold no URI");
        Check(!imsd::sip::HeaderUri(m, "Contact"), "HeaderUri: an absent header");
        const std::string crafted = "MESSAGE sip:u@h SIP/2.0\r\nP-Asserted-Identity: <sip:a\rRoute:x@h>\r\nFrom: <sip:b c@h>\r\nReply-To: sip:e\rRoute:x@h\r\nReferred-By: sip:g h@h\r\nTo: <sip:ok@h>\r\n\r\n";
        Check(!imsd::sip::HeaderUri(crafted, "P-Asserted-Identity") && !imsd::sip::HeaderUri(crafted, "From") && !imsd::sip::HeaderUri(crafted, "Reply-To") && !imsd::sip::HeaderUri(crafted, "Referred-By") && imsd::sip::HeaderUri(crafted, "To") == "sip:ok@h", "HeaderUri: a URI with a bare CR or a space in it is none, in brackets or bare");
        bool none = true;
        for (int b = 0; b <= 0x7F; b++) {
            if (b > 0x20 && b != 0x7F) continue;
            if (imsd::sip::HeaderUri(std::string("MESSAGE sip:u@h SIP/2.0\r\nFrom: <sip:a") + static_cast<char>(b) + "c@h>\r\n\r\n", "From")) none = false;
        }
        Check(none, "HeaderUri: a URI with a byte up to 0x20 or a DEL in it is none");
        // the value's first element: a list in one row, a quoted display name, a value that holds no URI
        auto one = [](std::string_view pai) { return imsd::sip::HeaderUri(std::format("MESSAGE sip:u@h SIP/2.0\r\nP-Asserted-Identity: {}\r\n\r\n", pai), "P-Asserted-Identity"); };
        Check(one("sip:ipsmgw.home2.net,tel:+31653085001") == "sip:ipsmgw.home2.net" && one("sip:ipsmgw.home2.net, tel:+31653085001") == "sip:ipsmgw.home2.net" && one("sip:ipsmgw.home2.net\t ,tel:+31653085001") == "sip:ipsmgw.home2.net" && one("sip:ipsmgw.home2.net,<tel:+31653085001>") == "sip:ipsmgw.home2.net" && one("<sip:ipsmgw.home2.net>,<tel:+31653085001>") == "sip:ipsmgw.home2.net" && one("sip:ipsmgw.home2.net;x=1,tel:+31653085001") == "sip:ipsmgw.home2.net", "HeaderUri: of a list in one row, the first element's URI");
        Check(one("\"Doe, John\" <sip:j@h>") == "sip:j@h" && one("\"a<b\" <sip:gw@h>") == "sip:gw@h" && one("\"a\\\"<b\" <sip:gw@h>") == "sip:gw@h" && one("\"a\\\\\" <sip:gw@h>") == "sip:gw@h" && one("\"\"<sip:gw@h>") == "sip:gw@h" && one("\"<sip:x@y>\" <sip:gw@h>;tag=1") == "sip:gw@h", "HeaderUri: a quoted display name is passed over — a `<`, a `,`, an escaped quote or an escaped backslash in it too, and an empty one");
        Check(!one("\"open<sip:x@h>") && !one("\"x\"sip:a@h") && !one("\"x\\"), "HeaderUri: a quote that does not close, or a display name with no bracketed URI after it, gives none");
        Check(one("sip:gw@h;tag=1;x=\"<a:b>\"") == "sip:gw@h", "HeaderUri: a bare URI ends at its first parameter, also when a later one holds a `<`");
        Check(!one("<sip:a@h,<tel:+1>") && !one("sip:a>b@h") && !one("<sip:a\"b@h>"), "HeaderUri: a URI with `<`, `>` or `\"` in it is none");
        Check(imsd::sip::Body(m) == "abc", "Body: what follows the header terminator");
        Check(imsd::sip::Body("OPTIONS sip:x SIP/2.0\r\nCSeq: 1 OPTIONS\r\n").empty(), "Body: none without a terminator");
    }

    // ---- WithoutHeader: a message less every line on which one header is
    //      found
    {
        const std::string r =
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
            "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 31\r\n"
            "\r\n"
            "P-Access-Network-Info: a body\r\n";
        const std::string bare =
            "SIP/2.0 200 OK\r\n"
            "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
            "Content-Type: text/plain\r\n"
            "Content-Length: 31\r\n"
            "\r\n"
            "P-Access-Network-Info: a body\r\n";
        Check(WithoutHeader(r, "P-Access-Network-Info") == bare, "WithoutHeader: the header's line is gone, the other lines and a body line that spells its name stay");
        Check(WithoutHeader(bare, "P-Access-Network-Info") == bare, "WithoutHeader: a message without the header comes back as it is");
        Check(WithoutHeader(r, "p-access-network-info") == bare, "WithoutHeader: the name in another letter case");
        Check(WithoutHeader(r, "P-Access-Network") == r && WithoutHeader(r, "Access-Network-Info") == r, "WithoutHeader: a name that is only part of a header's name takes nothing");
        const std::string twice = "BYE sip:a@b SIP/2.0\r\nP-Access-Network-Info: one\r\nCSeq: 2 BYE\r\nP-Access-Network-Info: two\r\n\r\n";
        Check(WithoutHeader(twice, "P-Access-Network-Info") == "BYE sip:a@b SIP/2.0\r\nCSeq: 2 BYE\r\n\r\n", "WithoutHeader: every line of the name, the last before the empty line too");
        Check(WithoutHeader("SIP/2.0 200 OK\r\nVia: x\r\nP-Access-Network-Info: v", "P-Access-Network-Info") == "SIP/2.0 200 OK\r\nVia: x\r\n", "WithoutHeader: a last line without its line end");
        Check(WithoutHeader("SIP/2.0 200 OK\r\nv: x\r\nTo: y\r\nVia: z\r\n\r\n", "Via") == "SIP/2.0 200 OK\r\nTo: y\r\n\r\n", "WithoutHeader: a header under its compact form goes as under its long one");
    }

    if (Failures == 0) std::println("Sip: all tests passed");
    return Failures != 0;   // not the count: `crafter-build test` takes an exit status of 77 for a skipped suite, and this suite has more checks than that
}
