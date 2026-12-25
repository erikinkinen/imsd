// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

/*
Imsd:Messages — the SIP request/response text the engine puts on the wire.

Every VoLTE message the daemon sends is assembled here from an explicit
context and the per-request variables so the builders
are pure functions with no hidden state: the engine owns the dialog bookkeeping
and the transport owns the socket (and takes the P-Access-Network-Info line
out of an answer the server ports send on neither path of the SA pair on
record), this module only formats bytes. That makes
each message byte-pinnable — tests/Messages compares a REGISTER pair and an INVITE
with strings cross-generated from the Python reference stack, header for header
but for the divergences that suite's header names.

Covers: the unprotected + protected REGISTER and the refresh re-REGISTER
(sec-agree, Security-Client/Verify, AKAv1-MD5 Authorization); the INVITE with
an AMR-WB SDP offer and IMS MMTEL feature tags; the in-dialog PRACK/BYE and
2xx/non-2xx ACK; CANCEL (reusing the INVITE branch); the 200 OK that echoes
an inbound request's dialog headers; the finals of the inbound MESSAGE
path, each Via row echoed and the To tagged unless it holds `tag=`
(RFC 3261 8.2.6.2); the 400 to a request whose datagram ended before its
body did (18.3); the UAS responses to an
inbound INVITE (100/180/200
and rejection finals); and the SIP MESSAGE that carries a short message's
RP-DATA to the service centre, or its RP-ACK/RP-ERROR back to the IP-SM-GW
(TS 24.341). Pure std C++.
*/

export module Imsd:Messages;
import std;
import :Util;
import :Aka;
import :Ipsec;
import :Sip;

export namespace imsd::msg {

    // Everything the builders need that is stable for the life of a
    // registration. Ports default to the fixed protected values; route and
    // ppi are filled in from the REGISTER 200 OK, securityServer from the
    // 401 (at a resume, from the state file).
    struct Context {
        imsd::aka::Identity id;
        std::string local;
        int portUc = imsd::util::PortUc;
        int portUs = imsd::util::PortUs;
        int initPort = 5060;
        // Transport of the protected leg (REGISTER 2 onwards): the Via token
        // of every request we send over it. TCP unless the engine fell back
        // to, or was told to use, UDP.
        std::string transport = "TCP";
        // The ESP ciphers Security-Client offers, in order (canonical names:
        // imsd::ipsec::ParseEalgOffer).
        std::vector<std::string> ealgOffer = imsd::ipsec::DefaultEalgOffer();
        // RFC 7254 IMEI URN for +sip.instance (e.g. urn:gsma:imei:35999999-
        // 000000-1); empty omits the parameter.
        std::string instanceId;
        // User-part of the registered-binding Contact URI. The stock modem
        // registers a fresh random UUID here, NOT the IMSI (oracle capture
        // 2026-07-21, journal/ims.md s53) — one of the two residual diffs vs
        // our REGISTER while MT calls still CSFB. Empty falls back to the
        // IMSI: the pre-oracle shape, which old state files resumed from and
        // the byte-pinned tests encode.
        std::string contactUser;
        // User-Agent header value for REGISTER; the stock modem sends its
        // build string (the other residual oracle diff). Empty omits.
        std::string userAgent;
        // From the successful REGISTER:
        std::string route;            // Route header value (Service-Route or fallback)
        std::string ppi;              // P-Preferred-Identity value
        std::string aor;              // default public identity (P-Associated-URI[0],
                                      // sip: entry preferred) — the identity for
                                      // self-targeted requests like reg-event
                                      // SUBSCRIBE; the temporary (IMSI-derived)
                                      // IMPU is barred for anything but REGISTER
        std::string securityServer;   // Security-Verify value: the 401's Security-Server list (from the state file on a resume)
        // P-Access-Network-Info value (imsd::aka::ParsePani from live mmcli
        // location: real MCC/MNC/TAC/ECI, FDD). Empty omits the header —
        // never fabricate one: the network reads it to learn which access
        // the UE is reachable on.
        // It rides in every request but the ACKs and the CANCEL and in every
        // response but a 100 Trying, a CANCEL's and BuildBadRequest's 400:
        // by TS 24.229 5.1.2A.1.1 and 5.1.2A.2 for a request within a
        // dialog and for the three kinds of response detail::AccessInfo
        // names (the 100 and the 400 are left out by imsd's choice), by RFC
        // 7315 5.7 for the ACKs and the CANCEL.
        std::string panInfo;
        // Advertise SMS over IP in the REGISTER Contact (+g.3gpp.smsip, TS
        // 24.341 5.3.2.2): the network then delivers terminating short
        // messages and submit reports to imsd as SIP MESSAGEs (a network that
        // also has a NAS SMS path chooses by operator policy, 5.3.3.4.2 NOTE
        // 2). Off unless the shell has SMS over IP handling to offer and turns
        // it on from its configuration.
        bool smsOverIp = false;
    };

    // A Via line: "Via: SIP/2.0/<transport> [local]:<port>;branch=z9hG4bK<b>;rport".
    //
    // Port rule (TS 24.229 5.1.1.4 / 33.203): every PROTECTED request carries
    // the protected SERVER port (portUs) in Via and Contact — that is the
    // port the network delivers terminating requests to (MT INVITE, NOTIFY,
    // in-dialog requests toward us). The protected CLIENT port (portUc) is
    // only the source port of the TCP connection we open; it never appears
    // in headers. Getting this wrong is invisible on the originating path
    // (TCP responses ride our own connection regardless) but silently kills
    // ALL terminating delivery: the P-CSCF has no deliverable flow toward a
    // Contact naming portUc, so MT calls fall back to CS and reg-event
    // NOTIFYs vanish (found live 2026-07-20; the stock modem puts its
    // port_us in both Via and Contact).
    inline std::string ViaLine(const Context& c, std::string_view transport, int port, std::string_view branch) {
        return std::format("Via: SIP/2.0/{} {};branch=z9hG4bK{};rport", transport, imsd::util::HostPort(c.local, port), branch);
    }

    // Security-Client value: one mechanism per offered cipher, each with the
    // SPIs and protected ports offered for the SA pairs this REGISTER may
    // set up — the in-use ones on an initial registration, new SPIs and a
    // new client port on a reregistration (TS 24.229 5.1.1.4.2 d; TS 33.203
    // 7.4.0: the server port stays). One pair of SPIs and one of ports for
    // the whole list (TS 33.203 7.2 NOTE 1, NOTE 2), the mechanisms
    // comma-separated in one header field (Annex H).
    inline std::string SecurityClient(const Context& c, std::uint32_t spiUc, std::uint32_t spiUs, int portUc, int portUs) {
        std::string v;
        for (const std::string& ealg : c.ealgOffer)
            v += std::format("{}ipsec-3gpp; alg=hmac-sha-1-96; ealg={}; " "spi-c={}; spi-s={}; port-c={}; port-s={}", v.empty() ? "" : ", ", ealg, spiUc, spiUs, portUc, portUs);
        return std::format("Security-Client: {}", v);
    }
    inline std::string SecurityClient(const Context& c, std::uint32_t spiUc, std::uint32_t spiUs) {
        return SecurityClient(c, spiUc, spiUs, c.portUc, c.portUs);
    }

    // Authorization line with an empty (unchallenged) digest — the first
    // REGISTER, before the 401 nonce is known.
    inline std::string AuthEmpty(const Context& c) {
        return std::format("Authorization: Digest username=\"{}\", realm=\"{}\", uri=\"{}\", " "nonce=\"\", response=\"\"", c.id.impi, c.id.domain, c.id.regUri);
    }

    // Authorization line with a computed AKAv1-MD5 response.
    inline std::string AuthAka(const Context& c, std::string_view nonce, std::string_view cnonce, std::string_view response) {
        return std::format(
            "Authorization: Digest username=\"{}\", realm=\"{}\", uri=\"{}\", "
            "nonce=\"{}\", qop=auth, nc=00000001, cnonce=\"{}\", response=\"{}\", "
            "algorithm=AKAv1-MD5",
            c.id.impi, c.id.domain, c.id.regUri, nonce, cnonce, response);
    }

    // REGISTER Contact media-feature tags. The MMTEL ICSI declares the
    // binding VOICE-capable: terminating access-domain selection only routes
    // incoming calls to contacts registered with it — without the tag the
    // network diverts straight to voicemail (KPN, observed live 2026-07-20;
    // the stock modem registers with exactly this ICSI). The URN colons are
    // percent-encoded (TS 24.229 7.2A.8.2 feature-tag coding; RFC 3841
    // matching compares the value as a string, so the encoding must match
    // what the network selects on — the stock modem sends exactly
    // urn%3Aurn-7%3A..., diag capture 2026-07-18). +sip.instance carries the
    // IMEI URN when known. +g.3gpp.smsip only when the shell asks
    // (Context::smsOverIp): it routes terminating SMS over IMS to imsd,
    // which loses texts unless the daemon handles them — and exact tag
    // parity including smsip + nw-init-ussi was tested live (2026-07-20,
    // stored binding echo-verified) and did NOT change terminating
    // access-domain selection for calls, so for calls the tags buy nothing.
    // The tag follows the ICSI.
    // The binding user-part every Contact we emit carries (see
    // Context::contactUser).
    inline std::string_view ContactUser(const Context& c) {
        return c.contactUser.empty() ? std::string_view(c.id.imsi)
                                     : std::string_view(c.contactUser);
    }

    inline std::string ContactFeatures(const Context& c) {
        std::string s;
        if (!c.instanceId.empty()) s += std::format(";+sip.instance=\"<{}>\"", c.instanceId);
        s += ";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"";
        if (c.smsOverIp) s += ";+g.3gpp.smsip";
        return s;
    }

    // The service URN an emergency INVITE targets (RFC 5031); Request-URI and
    // To both carry it (TS 24.229 5.1.6). No sos subtype: a dialled string
    // does not say police/ambulance/fire.
    inline constexpr std::string_view SosUrn = "urn:service:sos";

    // Emergency-number classification. 112 and 911 are emergency numbers on
    // every network (TS 22.101 §10.1.1), so they are compiled in; `extra`
    // adds carrier- or lab-specific numbers (the EMERGENCY_NUMBERS list —
    // e.g. a private test core's advertised short code). Exact match after
    // stripping "1 1 2"-style separators; prefixed/suffixed strings ("0112",
    // "1120") are ordinary numbers. SIM EF_ECC is not read yet.
    inline bool IsEmergency(std::string_view target, std::span<const std::string> extra = {}) {
        std::string t;
        for (char ch : target)
            if (ch != ' ' && ch != '-' && ch != '.') t.push_back(ch);
        if (t == "112" || t == "911") return true;
        for (const std::string& e : extra)
            if (!e.empty() && t == e) return true;
        return false;
    }

    // The original dialers expect the Dutch trunk-prefix conversion. An
    // external call manager owns its dial plan and emergency routing.
    enum class DialPlan { Legacy, OrdinaryVoice };
    inline std::string RuriFor(std::string_view target, std::string_view domain, DialPlan plan = DialPlan::Legacy) {
        std::string t;
        for (char ch : target)
            if (ch != ' ') t.push_back(ch);
        if (t.starts_with("+")) return std::format("sip:{}@{};user=phone", t, domain);
        if (t.starts_with("00")) return std::format("sip:+{}@{};user=phone", t.substr(2), domain);
        if (plan == DialPlan::Legacy && t.starts_with("0") && t.size() >= 9)
            return std::format("sip:+31{}@{};user=phone", t.substr(1), domain);
        return std::format("sip:{};phone-context={}@{};user=phone", t, domain, domain);
    }

    // The service centre's PSI a submission is addressed to (TS 24.341
    // 5.3.1.2 NOTE 1: the SC's E.164 number as a SIP URI with user=phone,
    // or a tel URI; the home domain as its host is imsd's choice). Only an
    // international number makes one — RuriFor's
    // dialled-number guess (a trunk 0 is Dutch) has no place here; a
    // service centre in another form is nullopt, and the caller says so.
    inline std::optional<std::string> ScPsi(std::string_view e164, std::string_view domain) {
        if (e164.size() < 2 || e164[0] != '+') return std::nullopt;
        for (char ch : e164.substr(1))
            if (ch < '0' || ch > '9') return std::nullopt;
        return std::format("sip:{}@{};user=phone", e164, domain);
    }

    namespace detail {
        inline std::string Join(std::span<const std::string> lines) {
            std::string s;
            for (std::size_t i = 0; i < lines.size(); i++) {
                s += lines[i];
                s += "\r\n";
            }
            return s;
        }

        // The P-Access-Network-Info line of a response with status `code`
        // to `request`, where the serving cell is known: TS 24.229
        // 5.1.2A.1.1 and 5.1.2A.2 have a UE insert the header into every
        // response it sends within a dialog, to a request for a dialog and
        // to a standalone method, those to a CANCEL excepted. A 100 Trying
        // gets none, by imsd's choice: a stateful proxy never forwards it
        // (RFC 3261 21.1.1; AGENTS.md §7.6).
        inline void AccessInfo(std::vector<std::string>& l, const Context& c, std::string_view request, int code) {
            if (c.panInfo.empty() || code == 100 || request.starts_with("CANCEL ")) return;
            l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        }
    }

    // ---- REGISTER -------------------------------------------------------

    // The first, unprotected REGISTER (UDP from the init port, CSeq 1, empty
    // digest, Supported: path). Triggers the 401 that carries the AKA nonce.
    std::string BuildRegisterInitial(const Context& c, std::string_view callid, std::string_view ftag, std::string_view branch, std::uint32_t spiUc, std::uint32_t spiUs) {
        std::vector<std::string> l = {
            std::format("REGISTER {} SIP/2.0", c.id.regUri),
            ViaLine(c, "UDP", c.initPort, branch),
            "Max-Forwards: 70",
            std::format("From: <{}>;tag={}", c.id.impu, ftag),
            std::format("To: <{}>", c.id.impu),
            std::format("Call-ID: {}", callid),
            "CSeq: 1 REGISTER",
            std::format("Contact: <sip:{}@{}>{};expires=600000", ContactUser(c), imsd::util::HostPort(c.local, c.initPort), ContactFeatures(c)),
            "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, NOTIFY, PRACK, UPDATE, MESSAGE, REFER",
            AuthEmpty(c),
            "Require: sec-agree",
            "Proxy-Require: sec-agree",
            SecurityClient(c, spiUc, spiUs),
            "Supported: sec-agree, path",
            "Expires: 600000",
        };
        if (!c.panInfo.empty()) l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        if (!c.userAgent.empty()) l.push_back(std::format("User-Agent: {}", c.userAgent));
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // A protected REGISTER over the IPsec/TCP flow. Always advertises
    // Supported: sec-agree, path — RFC 3327: 'path' here is the UA's
    // declaration that it is reachable via the Path the P-CSCF inserted,
    // i.e. the route every terminating request (NOTIFY, MT INVITE) takes.
    // The stock oracle sends it in BOTH REGISTERs (2026-07-21 capture,
    // reg2 build at 19:30:44); an earlier reading that reg2 omits it was
    // wrong and cost us all terminating delivery. `authLine` is a full
    // Authorization line: AuthAka with the challenge's answer for the
    // initial registration's second REGISTER and, verbatim, for every
    // reregistration after it (TS 24.229 5.1.1.4.2 a: the last received
    // nonce, the last calculated response); AuthEmpty for a registration
    // resumed from a pre-0.3.11 state file, on every reregistration until
    // its next fresh registration. A
    // reregistration also passes NEW SPIs and the client port it proposes
    // for a re-authentication's SA pairs (`portUc`, TS 33.203 7.4.0: the
    // server port stays); 0 offers the in-use client port, the initial
    // registration's case.
    std::string BuildRegisterProtected(const Context& c, std::string_view callid, std::string_view ftag, std::string_view branch, int cseq, std::uint32_t spiUc, std::uint32_t spiUs, std::string_view authLine, int portUc = 0) {
        std::vector<std::string> l = {
            std::format("REGISTER {} SIP/2.0", c.id.regUri),
            ViaLine(c, c.transport, c.portUs, branch),
            "Max-Forwards: 70",
            std::format("From: <{}>;tag={}", c.id.impu, ftag),
            std::format("To: <{}>", c.id.impu),
            std::format("Call-ID: {}", callid),
            std::format("CSeq: {} REGISTER", cseq),
            std::format("Contact: <sip:{}@{}>{};expires=600000", ContactUser(c), imsd::util::HostPort(c.local, c.portUs), ContactFeatures(c)),
            "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, NOTIFY, PRACK, UPDATE, MESSAGE, REFER",
            std::string(authLine),
            "Require: sec-agree",
            "Proxy-Require: sec-agree",
            SecurityClient(c, spiUc, spiUs, portUc ? portUc : c.portUc, c.portUs),
            std::format("Security-Verify: {}", c.securityServer),
        };
        l.push_back("Supported: sec-agree, path");
        l.push_back("Expires: 600000");
        if (!c.panInfo.empty()) l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        if (!c.userAgent.empty()) l.push_back(std::format("User-Agent: {}", c.userAgent));
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // SUBSCRIBE to the registration event package (RFC 3680) for our own
    // AOR — TS 24.229 5.1.1.3 requires it after registration. The immediate
    // NOTIFY carries application/reginfo+xml with every binding the S-CSCF
    // holds for the implicit registration set, feature tags as stored — the
    // network's own view of what terminating routing selects on. Same
    // sec-agree/route shape as the other protected in-flow requests; a new
    // dialog (fresh Call-ID, CSeq 1) per subscription.
    std::string BuildSubscribeReg(const Context& c, std::string_view callid, std::string_view ftag, std::string_view branch) {
        std::string_view aor = c.aor.empty() ? std::string_view(c.id.impu)
                                             : std::string_view(c.aor);
        std::vector<std::string> l = {
            std::format("SUBSCRIBE {} SIP/2.0", aor),
            ViaLine(c, c.transport, c.portUs, branch),
            "Max-Forwards: 70",
            std::format("Route: {}", c.route),
            std::format("From: <{}>;tag={}", aor, ftag),
            std::format("To: <{}>", aor),
            std::format("Call-ID: {}", callid),
            "CSeq: 1 SUBSCRIBE",
            std::format("Contact: <sip:{}@{}>", ContactUser(c), imsd::util::HostPort(c.local, c.portUs)),
            "Event: reg",
            "Accept: application/reginfo+xml",
            "Expires: 600000",
        };
        // P-Preferred-Identity is a hint (RFC 3325) — omitted when no public
        // identity has been learned yet; the network asserts one regardless.
        if (!c.ppi.empty()) l.push_back(std::format("P-Preferred-Identity: <{}>", c.ppi));
        if (!c.panInfo.empty()) l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        l.push_back(std::format("Security-Verify: {}", c.securityServer));
        l.push_back("Proxy-Require: sec-agree");
        l.push_back("Require: sec-agree");
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // ---- call dialog ----------------------------------------------------

    // A dialog as the engine keeps it.
    // For an outgoing call itag is our From tag and dialogTo is learned from
    // the responses; for an incoming call itag is the To tag we mint,
    // dialogTo is the caller's From, and both feed BuildInDialog identically
    // (our requests always put OUR tag in From and the remote's in To).
    struct Dialog {
        std::string ruri;
        std::string callid;
        std::string itag;           // our (local) dialog tag
        std::string invBranch;      // INVITE Via branch (CANCEL reuses it)
        std::optional<std::string> dialogTo;     // remote To/From incl. tag, once known
        std::vector<std::string> recordRoute;    // route set, UAC order (see DialogRoute)
        std::optional<std::string> remoteTarget; // remote Contact URI
        std::string localUri;       // our URI in this dialog: the UAS takes the
                                    // INVITE's To URI; empty = CallerId(c) (UAC)
        int invCseq = 1;            // our INVITE's sequence number: its CANCEL
                                    // and its ACK carry it, a PRACK's RAck
                                    // names it
        int sessionExpires = 1800;  // the session interval our INVITE asks for
                                    // (RFC 4028 4), in seconds
        int minSe = 90;             // the Min-SE our INVITE carries (RFC 4028 5)
    };

    // The identity we sign our own requests with: the registered public
    // identity (P-Associated-URI sip: entry), else the tel: one, and the
    // identity's own (an ISIM's first, or the IMSI-derived temporary IMPU)
    // only before either is learned. 3GPP allows
    // the temporary IMPU in REGISTER alone; a P-CSCF that does not overwrite
    // From shows it to the callee (Telia, 2026-09-01: the reporter's IMSI on
    // the far phone) and a strict one may reject the request.
    inline std::string_view CallerId(const Context& c) {
        if (!c.aor.empty()) return c.aor;
        if (!c.ppi.empty()) return c.ppi;
        return c.id.impu;
    }

    // From URI of a request inside a dialog (RFC 3261 12.2.1.1: the dialog's
    // local URI — as UAS that is the INVITE's To, as UAC our caller identity).
    inline std::string_view FromUri(const Context& c, const Dialog& d) {
        return d.localUri.empty() ? CallerId(c) : std::string_view(d.localUri);
    }

    // Dialog route set: the reversed Record-Route, or the registration Route
    // when none was recorded (imsd._dialog_route).
    inline std::string DialogRoute(const Context& c, const Dialog& d) {
        if (d.recordRoute.empty()) return c.route;
        std::string s;
        for (std::size_t i = d.recordRoute.size(); i-- > 0;) {
            s += d.recordRoute[i];
            if (i != 0) s += ", ";
        }
        return s;
    }

    // INVITE with an AMR-WB SDP offer (passed in, built by Imsd:Sdp). MMTEL
    // ICSI feature tags + sec-agree + session timers, as imsd._send_invite; the
    // sequence number, the session interval and its minimum are the dialog's.
    std::string BuildInvite(const Context& c, const Dialog& d, std::string_view sdp, bool precond) {
        std::string supported = precond ? "100rel, timer, precondition"
                                        : "100rel, timer";
        std::vector<std::string> l = {
            std::format("INVITE {} SIP/2.0", d.ruri),
            ViaLine(c, c.transport, c.portUs, d.invBranch),
            "Max-Forwards: 70",
            std::format("Route: {}", c.route),
            std::format("From: <{}>;tag={}", FromUri(c, d), d.itag),
            std::format("To: <{}>", d.ruri),
            std::format("Call-ID: {}", d.callid),
            std::format("CSeq: {} INVITE", d.invCseq),
            std::format("Contact: <sip:{}@{}>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"", ContactUser(c), imsd::util::HostPort(c.local, c.portUs)),
            "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, REFER",
            std::format("Supported: {}", supported),
            "Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"",
        };
        // see BuildSubscribeReg: P-Preferred-Identity only when known
        if (!c.ppi.empty()) l.push_back(std::format("P-Preferred-Identity: <{}>", c.ppi));
        if (!c.panInfo.empty()) l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        l.push_back(std::format("Security-Verify: {}", c.securityServer));
        l.push_back("Proxy-Require: sec-agree");
        l.push_back("Require: sec-agree");
        l.push_back(std::format("Session-Expires: {};refresher=uac", d.sessionExpires));
        l.push_back(std::format("Min-SE: {}", d.minSe));
        l.push_back("Content-Type: application/sdp");
        l.push_back(std::format("Content-Length: {}", sdp.size()));
        l.push_back("");
        return detail::Join(l) + std::string(sdp);
    }

    // An in-dialog request (PRACK, BYE, UPDATE...) over the dialog route set.
    // `extra` lines go after CSeq; an optional body sets Content-Type/Length.
    // P-Access-Network-Info as in the INVITE (TS 24.229 5.1.2A.1.1,
    // 5.1.2A.2); the ACKs and the CANCEL, built below, carry none (RFC 7315
    // 5.7: the header appears in no ACK and no CANCEL).
    std::string BuildInDialog(const Context& c, const Dialog& d, std::string_view method, int cseq, std::string_view viaBranch, std::span<const std::string> extra = {}, std::string_view body = {}, std::string_view ctype = {}) {
        std::string target = d.remoteTarget.value_or(d.ruri);
        std::string to = d.dialogTo.value_or(std::format("<{}>", d.ruri));
        std::vector<std::string> l = {
            std::format("{} {} SIP/2.0", method, target),
            ViaLine(c, c.transport, c.portUs, viaBranch),
            "Max-Forwards: 70",
            std::format("Route: {}", DialogRoute(c, d)),
            std::format("From: <{}>;tag={}", FromUri(c, d), d.itag),
            std::format("To: {}", to),
            std::format("Call-ID: {}", d.callid),
            std::format("CSeq: {} {}", cseq, method),
        };
        for (const std::string& e : extra)
            l.push_back(e);
        if (!c.panInfo.empty()) l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        if (!body.empty()) {
            l.push_back(std::format("Content-Type: {}", ctype));
            l.push_back(std::format("Content-Length: {}", body.size()));
            l.push_back("");
            return detail::Join(l) + std::string(body);
        }
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // A re-INVITE refreshes the Contact but keeps both dialog tags and
    // the established route set (RFC 3261 §14.1). An initial INVITE's
    // Request-URI may name a telephone number rather than the peer's UA.
    std::string BuildReinvite(const Context& c, const Dialog& d, int cseq, std::string_view branch, std::string_view sdp) {
        std::array<std::string, 6> extra = {
            std::format("Contact: <sip:{}@{}>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"", ContactUser(c), imsd::util::HostPort(c.local, c.portUs)),
            "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, REFER",
            "Supported: 100rel, timer",
            std::format("Security-Verify: {}", c.securityServer),
            "Proxy-Require: sec-agree",
            "Require: sec-agree",
        };
        return BuildInDialog(c, d, "INVITE", cseq, branch, extra, sdp, "application/sdp");
    }

    // ACK for a 2xx final: a new transaction over the dialog route to the
    // remote target, echoing the dialog To (with the remote tag).
    std::string BuildAck2xx(const Context& c, const Dialog& d, std::string_view viaBranch, std::string_view toHeader) {
        std::string target = d.remoteTarget.value_or(d.ruri);
        std::string to = d.dialogTo.value_or(std::string(toHeader));
        std::vector<std::string> l = {
            std::format("ACK {} SIP/2.0", target),
            ViaLine(c, c.transport, c.portUs, viaBranch),
            "Max-Forwards: 70",
            std::format("Route: {}", DialogRoute(c, d)),
            std::format("From: <{}>;tag={}", FromUri(c, d), d.itag),
            std::format("To: {}", to),
            std::format("Call-ID: {}", d.callid),
            std::format("CSeq: {} ACK", d.invCseq),
            "Content-Length: 0",
        };
        return std::format("{}\r\n", detail::Join(l));
    }

    // ACK for a non-2xx final: hop-by-hop over the INVITE's own branch,
    // Request-URI and Route, echoing the response's To.
    std::string BuildAckNon2xx(const Context& c, const Dialog& d, std::string_view toHeader, bool inDialog = false) {
        std::vector<std::string> l = {
            std::format("ACK {} SIP/2.0", inDialog ? d.remoteTarget.value_or(d.ruri) : d.ruri),
            ViaLine(c, c.transport, c.portUs, d.invBranch),
            "Max-Forwards: 70",
            std::format("Route: {}", inDialog ? DialogRoute(c, d) : c.route),
            std::format("From: <{}>;tag={}", FromUri(c, d), d.itag),
            std::format("To: {}", toHeader),
            std::format("Call-ID: {}", d.callid),
            std::format("CSeq: {} ACK", d.invCseq),
            "Content-Length: 0",
        };
        return std::format("{}\r\n", detail::Join(l));
    }

    // CANCEL: RFC 3261 requires it copy the INVITE's branch + CSeq number.
    std::string BuildCancel(const Context& c, const Dialog& d) {
        std::vector<std::string> l = {
            std::format("CANCEL {} SIP/2.0", d.ruri),
            ViaLine(c, c.transport, c.portUs, d.invBranch),
            "Max-Forwards: 70",
            std::format("Route: {}", c.route),
            std::format("From: <{}>;tag={}", FromUri(c, d), d.itag),
            std::format("To: <{}>", d.ruri),
            std::format("Call-ID: {}", d.callid),
            std::format("CSeq: {} CANCEL", d.invCseq),
            "Content-Length: 0",
        };
        return std::format("{}\r\n", detail::Join(l));
    }

    // A response to an inbound INVITE — the UAS side of call setup. Unlike
    // BuildResponse200 (first Via only, fine for hop-by-hop CANCEL/BYE
    // answers), an INVITE response travels the whole proxy chain back to the
    // caller: it must echo EVERY Via in order, return the Record-Route set on
    // dialog-establishing (1xx/2xx) responses, and mint the dialog's local
    // half by tagging To (all but 100 Trying, which is hop-by-hop and
    // tagless). 1xx/2xx carry our Contact (the dialog's remote target for the
    // caller) and Allow; `extra` appends headers (RSeq, Session-Expires...);
    // P-Access-Network-Info follows them where the cell is known, in all
    // but a 100; `sdp` turns a 200 into the answer.
    std::string BuildInviteResponse(const Context& c, std::string_view invite, int code, std::string_view text, std::string_view toTag, std::optional<std::string_view> sdp = std::nullopt, std::span<const std::string> extra = {}) {
        std::vector<std::string> l = {std::format("SIP/2.0 {} {}", code, text)};
        for (auto v : imsd::sip::Headers(invite, "Via"))
            l.push_back(std::format("Via: {}", v));
        if (code < 300)
            for (auto v : imsd::sip::Headers(invite, "Record-Route"))
                l.push_back(std::format("Record-Route: {}", v));
        if (auto f = imsd::sip::Header(invite, "From")) l.push_back(std::format("From: {}", *f));
        if (auto t = imsd::sip::Header(invite, "To")) {
            if (code == 100 || t->contains("tag=")) l.push_back(std::format("To: {}", *t));
            else
                l.push_back(std::format("To: {};tag={}", *t, toTag));
        }
        if (auto ci = imsd::sip::Header(invite, "Call-ID")) l.push_back(std::format("Call-ID: {}", *ci));
        if (auto cs = imsd::sip::Header(invite, "CSeq")) l.push_back(std::format("CSeq: {}", *cs));
        if (code != 100 && code < 300) {
            l.push_back(std::format("Contact: <sip:{}@{}>", ContactUser(c), imsd::util::HostPort(c.local, c.portUs)));
            l.push_back("Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, REFER");
        }
        for (const std::string& e : extra)
            l.push_back(e);
        detail::AccessInfo(l, c, invite, code);
        if (sdp) {
            l.push_back("Content-Type: application/sdp");
            l.push_back(std::format("Content-Length: {}", sdp->size()));
            l.push_back("");
            return detail::Join(l) + std::string(*sdp);
        }
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // The final for an inbound MESSAGE outside a call's dialog — the 200 to one we took, the 480 or
    // 488 to one we did not: each Via row echoed in order (RFC 3261
    // 8.2.6.2), From, To with
    // `toTag` added unless the request's To holds `tag=` (8.2.6.2 again),
    // Call-ID and CSeq, then P-Access-Network-Info where the cell is known;
    // no body. The shell's answers to any other request
    // outside a call but an INVITE (an OPTIONS, a NOTIFY, a method it does
    // not handle) keep BuildResponse200's hop-by-hop shape, as before,
    // unless the request is cut short: BuildBadRequest's 400 has this one.
    std::string BuildResponse(const Context& c, std::string_view request, int code, std::string_view text, std::string_view toTag) {
        std::vector<std::string> l = {std::format("SIP/2.0 {} {}", code, text)};
        for (auto v : imsd::sip::Headers(request, "Via")) l.push_back(std::format("Via: {}", v));
        if (auto f = imsd::sip::Header(request, "From")) l.push_back(std::format("From: {}", *f));
        if (auto t = imsd::sip::Header(request, "To")) {
            if (t->contains("tag=")) l.push_back(std::format("To: {}", *t));
            else l.push_back(std::format("To: {};tag={}", *t, toTag));
        }
        if (auto ci = imsd::sip::Header(request, "Call-ID")) l.push_back(std::format("Call-ID: {}", *ci));
        if (auto cs = imsd::sip::Header(request, "CSeq")) l.push_back(std::format("CSeq: {}", *cs));
        detail::AccessInfo(l, c, request, code);
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // The 400 to a request whose datagram ended before its body did (RFC
    // 3261 18.3), from the request's header section
    // (imsd::sip::CutShortRequest), as BuildResponse makes a final. imsd
    // keeps nothing of such a request, so the tag it adds to a To that holds
    // none is made from the request itself, "in a manner that will generate
    // the same tag for the same request consistently" (8.2.7), and from
    // `secret`, which the
    // caller draws once for the run: the randomness 19.3 asks of a tag. It
    // is the first sixteen hex digits of the MD5 of the secret and that
    // header section. The transport answers with it, without the
    // registration's context: it carries no P-Access-Network-Info.
    std::string BuildBadRequest(std::string_view head, std::string_view secret) {
        return BuildResponse({}, head, 400, "Bad Request", imsd::util::Md5::HexDigest(std::format("{}{}", secret, head)).substr(0, 16));
    }

    // A 200 OK for an inbound request: echo Via/From/To/Call-ID/CSeq in order,
    // then either an SDP answer (with our Contact) or an empty body.
    // `extra` appends headers (Session-Expires echo for refreshes...), and
    // P-Access-Network-Info follows them where the cell is known, unless
    // the request is a CANCEL.
    std::string BuildResponse200(const Context& c, std::string_view request, std::optional<std::string_view> sdp = std::nullopt, std::span<const std::string> extra = {}) {
        std::vector<std::string> l = {"SIP/2.0 200 OK"};
        for (std::string_view h : {"Via", "From", "To", "Call-ID", "CSeq"})
            if (auto v = imsd::sip::Header(request, h)) l.push_back(std::format("{}: {}", h, *v));
        for (const auto& e : extra)
            l.push_back(e);
        detail::AccessInfo(l, c, request, 200);
        if (sdp) {
            l.push_back(std::format("Contact: <sip:{}@{}>", ContactUser(c), imsd::util::HostPort(c.local, c.portUs)));
            l.push_back("Content-Type: application/sdp");
            l.push_back(std::format("Content-Length: {}", sdp->size()));
            l.push_back("");
            return detail::Join(l) + std::string(*sdp);
        }
        l.push_back("Content-Length: 0");
        return std::format("{}\r\n", detail::Join(l));
    }

    // ---- SMS over IP ----------------------------------------------------

    constexpr std::string_view SmsContentType = "application/vnd.3gpp.sms";

    // A SIP MESSAGE carrying an SM-RL message (TS 24.011) as its body — the
    // RP-DATA of a submission to the service centre's PSI (TS 24.341
    // 5.3.1.2: `target` is the Request-URI and the To — `ScPsi`),
    // or the RP-ACK/RP-ERROR of a delivery report to the IP-SM-GW (5.3.2.4:
    // `target` is the IP-SM-GW, `inReplyTo` the delivered MESSAGE's
    // Call-ID). Out of dialog: a Call-ID of its own, CSeq 1,
    // the registration's Route, our public identity in From, and no Contact
    // (RFC 3428 §4). The same P-Preferred-Identity, P-Access-Network-Info
    // and sec-agree headers as the INVITE and the reg-event SUBSCRIBE.
    std::string BuildMessageSms(const Context& c, std::string_view target, std::string_view callid, std::string_view ftag, std::string_view branch, std::span<const std::uint8_t> rp, std::string_view inReplyTo = {}) {
        std::vector<std::string> l = {
            std::format("MESSAGE {} SIP/2.0", target),
            ViaLine(c, c.transport, c.portUs, branch),
            "Max-Forwards: 70",
            std::format("Route: {}", c.route),
            std::format("From: <{}>;tag={}", CallerId(c), ftag),
            std::format("To: <{}>", target),
            std::format("Call-ID: {}", callid),
            "CSeq: 1 MESSAGE",
        };
        if (!inReplyTo.empty()) l.push_back(std::format("In-Reply-To: {}", inReplyTo));
        if (!c.ppi.empty()) l.push_back(std::format("P-Preferred-Identity: <{}>", c.ppi));
        if (!c.panInfo.empty()) l.push_back(std::format("P-Access-Network-Info: {}", c.panInfo));
        l.push_back(std::format("Security-Verify: {}", c.securityServer));
        l.push_back("Proxy-Require: sec-agree");
        l.push_back("Require: sec-agree");
        l.push_back(std::format("Content-Type: {}", SmsContentType));
        l.push_back(std::format("Content-Length: {}", rp.size()));
        l.push_back("");
        std::string out = detail::Join(l);
        out.append(reinterpret_cast<const char*>(rp.data()), rp.size());
        return out;
    }
}
