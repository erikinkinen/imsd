// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

// Imsd:Messages unit tests — the initial and the protected REGISTER and the INVITE
// compared byte-for-byte against a reference message cross-generated from the
// Python VoLTE stack with pinned tags/branches/SPIs; their variants and the other
// builders against a message written here or by their lines (BuildInviteResponse
// by the lines of one 180 and by its answers to an INVITE in long and in
// compact form). A divergence here is a wire-format change, i.e. a
// registration or call that the commercial IMS core may reject; these are the
// hardest pins in the project. Three deliberate post-parity divergences:
// the REGISTER Contact carries +sip.instance and the MMTEL ICSI feature tag
// (the Python stack registered without them, which made the network divert
// incoming calls to voicemail — see ContactFeatures in Imsd:Messages), and
// every ICSI feature-tag value is percent-encoded (urn%3Aurn-7%3A...) — the
// TS 24.229 coding and what the stock modem sends on the wire; the Python
// stack's plain-colon form is a different string under RFC 3841 matching
// and left terminating access-domain selection routing incoming calls to
// CS fallback (observed live 2026-07-20); and the REGISTERs' Security-Client
// carries the default offer's two mechanisms, where the Python stack offered
// one cipher. The two REGISTERs once more on an identity an ISIM holds: the
// pinned ones with the card's names in place of the derived ones. The INVITE,
// its CANCEL and its ACKs once more for a dialog with another sequence number,
// session interval and Min-SE than the pinned 1, 1800 and 90. Which
// messages carry P-Access-Network-Info where the cell is known, and that the
// PRACK, the BYE and the responses that carry it carry none where it is not.
// Then the
// SMS over IP shapes: the
// +g.3gpp.smsip Contact tag behind Context::smsOverIp, the MESSAGE carrying
// an RP-DATA to the service centre and the one carrying an RP-ACK to the
// IP-SM-GW with In-Reply-To (TS 24.341 5.3.1.2, 5.3.2.4), and a final other
// than 200 for an inbound request.
import std;
import Imsd;

using namespace imsd::msg;

namespace {
    int Failures = 0;
    void Check(bool cond, std::string_view msg) {
        if (!cond) {
            std::println(std::cerr, "FAIL: {}", msg);
            ++Failures;
        }
    }
    void Eq(std::string_view got, std::string_view want, std::string_view msg) {
        if (got != want) {
            std::println(std::cerr, "FAIL: {}\n--- got ---\n{}\n--- want ---\n{}", msg, got, want);
            ++Failures;
        }
    }

    Context MakeCtx() {
        Context c;
        c.id = imsd::aka::MakeIdentity("001010123456789", "001", "01");
        c.local = "2001:db8::db43";
        c.route = "<sip:[2001:db8::105]:6000;lr>";
        c.ppi = "tel:+31611111111";
        c.securityServer =
            "ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; "
            "spi-c=86438593; spi-s=86438592; port-c=33421; port-s=6000";
        c.instanceId = "urn:gsma:imei:35999999-000000-1";
        c.panInfo = "3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0";
        return c;
    }

    constexpr std::string_view Reg1 =
        "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/UDP [2001:db8::db43]:5060;branch=z9hG4bKREGBRANCH123456;rport\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>;tag=FTAG5678\r\n"
        "To: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>\r\n"
        "Call-ID: REGCALLID@2001:db8::db43\r\n"
        "CSeq: 1 REGISTER\r\n"
        "Contact: <sip:001010123456789@[2001:db8::db43]:5060>;+sip.instance=\"<urn:gsma:imei:35999999-000000-1>\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";expires=600000\r\n"
        "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, NOTIFY, PRACK, UPDATE, MESSAGE, REFER\r\n"
        "Authorization: Digest username=\"001010123456789@ims.mnc001.mcc001.3gppnetwork.org\", realm=\"ims.mnc001.mcc001.3gppnetwork.org\", uri=\"sip:ims.mnc001.mcc001.3gppnetwork.org\", nonce=\"\", response=\"\"\r\n"
        "Require: sec-agree\r\n"
        "Proxy-Require: sec-agree\r\n"
        "Security-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062\r\n"
        "Supported: sec-agree, path\r\n"
        "Expires: 600000\r\n"
        "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    constexpr std::string_view Reg2 =
        "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKREGBRANCH123456;rport\r\n"
        "Max-Forwards: 70\r\n"
        "From: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>;tag=FTAG5678\r\n"
        "To: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>\r\n"
        "Call-ID: REGCALLID@2001:db8::db43\r\n"
        "CSeq: 2 REGISTER\r\n"
        "Contact: <sip:001010123456789@[2001:db8::db43]:45062>;+sip.instance=\"<urn:gsma:imei:35999999-000000-1>\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";expires=600000\r\n"
        "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, NOTIFY, PRACK, UPDATE, MESSAGE, REFER\r\n"
        "Authorization: Digest username=\"001010123456789@ims.mnc001.mcc001.3gppnetwork.org\", realm=\"ims.mnc001.mcc001.3gppnetwork.org\", uri=\"sip:ims.mnc001.mcc001.3gppnetwork.org\", nonce=\"NONCEXYZ\", qop=auth, nc=00000001, cnonce=\"CNONCE0123456789\", response=\"RESP0000\", algorithm=AKAv1-MD5\r\n"
        "Require: sec-agree\r\n"
        "Proxy-Require: sec-agree\r\n"
        "Security-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062\r\n"
        "Security-Verify: ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=86438593; spi-s=86438592; port-c=33421; port-s=6000\r\n"
        "Supported: sec-agree, path\r\n"
        "Expires: 600000\r\n"
        "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
        "Content-Length: 0\r\n"
        "\r\n";

    constexpr std::string_view Sdp =
        "v=0\r\n"
        "o=- 7777777 7777777 IN IP6 2001:db8::db43\r\n"
        "s=-\r\n"
        "c=IN IP6 2001:db8::db43\r\n"
        "t=0 0\r\n"
        "m=audio 50004 RTP/AVP 97 99 98 100\r\n"
        "b=AS:41\r\n"
        "b=RS:512\r\n"
        "b=RR:1536\r\n"
        "a=rtpmap:97 AMR-WB/16000/1\r\n"
        "a=fmtp:97 octet-align=1;mode-change-capability=2;max-red=0\r\n"
            "a=rtpmap:99 AMR/8000/1\r\n"
            "a=fmtp:99 octet-align=1;mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:98 telephone-event/16000\r\n"
        "a=fmtp:98 0-15\r\n"
            "a=rtpmap:100 telephone-event/8000\r\n"
            "a=fmtp:100 0-15\r\n"
        "a=ptime:20\r\n"
        "a=maxptime:240\r\n"
        "a=sendrecv\r\n";

    constexpr std::string_view Invite =
        "INVITE sip:1233;phone-context=ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org;user=phone SIP/2.0\r\n"
        "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKINVBRANCH0000000000;rport\r\n"
        "Max-Forwards: 70\r\n"
        "Route: <sip:[2001:db8::105]:6000;lr>\r\n"
        "From: <tel:+31611111111>;tag=ITAG123456\r\n"
        "To: <sip:1233;phone-context=ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org;user=phone>\r\n"
        "Call-ID: CALLID789@2001:db8::db43\r\n"
        "CSeq: 1 INVITE\r\n"
        "Contact: <sip:001010123456789@[2001:db8::db43]:45062>;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n"
        "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, REFER\r\n"
        "Supported: 100rel, timer\r\n"
        "Accept-Contact: *;+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\"\r\n"
        "P-Preferred-Identity: <tel:+31611111111>\r\n"
        "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
        "Security-Verify: ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=86438593; spi-s=86438592; port-c=33421; port-s=6000\r\n"
        "Proxy-Require: sec-agree\r\n"
        "Require: sec-agree\r\n"
        "Session-Expires: 1800;refresher=uac\r\n"
        "Min-SE: 90\r\n"
        "Content-Type: application/sdp\r\n"
        "Content-Length: 466\r\n"
        "\r\n"
        "v=0\r\n"
        "o=- 7777777 7777777 IN IP6 2001:db8::db43\r\n"
        "s=-\r\n"
        "c=IN IP6 2001:db8::db43\r\n"
        "t=0 0\r\n"
        "m=audio 50004 RTP/AVP 97 99 98 100\r\n"
        "b=AS:41\r\n"
        "b=RS:512\r\n"
        "b=RR:1536\r\n"
        "a=rtpmap:97 AMR-WB/16000/1\r\n"
        "a=fmtp:97 octet-align=1;mode-change-capability=2;max-red=0\r\n"
            "a=rtpmap:99 AMR/8000/1\r\n"
            "a=fmtp:99 octet-align=1;mode-change-capability=2;max-red=0\r\n"
        "a=rtpmap:98 telephone-event/16000\r\n"
        "a=fmtp:98 0-15\r\n"
            "a=rtpmap:100 telephone-event/8000\r\n"
            "a=fmtp:100 0-15\r\n"
        "a=ptime:20\r\n"
        "a=maxptime:240\r\n"
        "a=sendrecv\r\n";

    constexpr std::string_view Subscribe =
        "SUBSCRIBE sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n"
        "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKSUBBRANCH0000000000;rport\r\n"
        "Max-Forwards: 70\r\n"
        "Route: <sip:[2001:db8::105]:6000;lr>\r\n"
        "From: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>;tag=STAG1234\r\n"
        "To: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>\r\n"
        "Call-ID: SUBCALLID@2001:db8::db43\r\n"
        "CSeq: 1 SUBSCRIBE\r\n"
        "Contact: <sip:001010123456789@[2001:db8::db43]:45062>\r\n"
        "Event: reg\r\n"
        "Accept: application/reginfo+xml\r\n"
        "Expires: 600000\r\n"
        "P-Preferred-Identity: <tel:+31611111111>\r\n"
        "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
        "Security-Verify: ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=86438593; spi-s=86438592; port-c=33421; port-s=6000\r\n"
        "Proxy-Require: sec-agree\r\n"
        "Require: sec-agree\r\n"
        "Content-Length: 0\r\n"
        "\r\n";
}

int main() {
    Context c = MakeCtx();

    // ---- REGISTER (initial + protected), byte-exact (the header of this
    // file has what differs from the Python stack's bytes)
    Eq(BuildRegisterInitial(c, "REGCALLID@2001:db8::db43", "FTAG5678",
                            "REGBRANCH123456", 7449812u, 176466735u),
       Reg1, "unprotected REGISTER");
    {
        std::string auth = AuthAka(c, "NONCEXYZ", "CNONCE0123456789", "RESP0000");
        Eq(BuildRegisterProtected(c, "REGCALLID@2001:db8::db43", "FTAG5678",
                                  "REGBRANCH123456", 2, 7449812u, 176466735u, auth),
           Reg2, "protected REGISTER");
    }

    // ---- a reregistration (the keepalive refresh, a resume): the last
    // challenge answer verbatim, new SPIs and a new client port in
    // Security-Client, the server port unchanged (TS 24.229 5.1.1.4.2,
    // TS 33.203 7.4.0)
    {
        std::string auth = AuthAka(c, "NONCEXYZ", "CNONCE0123456789", "RESP0000");
        std::string r3 = BuildRegisterProtected(c, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 3, 55555u, 66666u, auth, 45063);
        Check(r3.contains("\r\nSecurity-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=55555; spi-s=66666; port-c=45063; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=55555; spi-s=66666; port-c=45063; port-s=45062\r\n"), "refresh Security-Client: new SPIs, a new client port, the same server port, in both mechanisms");
        Check(r3.contains("\r\nCSeq: 3 REGISTER\r\n") && r3.contains("\r\nVia: SIP/2.0/TCP [2001:db8::db43]:45062;") && r3.contains("@[2001:db8::db43]:45062>"), "refresh: CSeq+1, the server port in Via and Contact");
        Check(r3.contains(std::format("\r\n{}\r\n", auth)), "refresh carries the last challenge answer verbatim");
        std::string r3same = BuildRegisterProtected(c, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 3, 55555u, 66666u, auth);
        Check(r3same.contains("port-c=45061; port-s=45062\r\n"), "without a client port the in-use one is offered (the initial registration's second REGISTER)");
    }

    // ---- the offer: one mechanism per offered cipher, in the list's order,
    // every one with the REGISTER's SPIs and ports
    {
        Check(c.ealgOffer == imsd::ipsec::DefaultEalgOffer(), "the default context offers the default list");
        Context one = c;
        one.ealgOffer = {"aes-cbc"};
        Check(BuildRegisterInitial(one, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u).contains("\r\nSecurity-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062\r\n"), "one cipher offered: one mechanism, the header as it was before the default offer had two");
        Context two = c;
        two.ealgOffer = {"aes-cbc", "null"};
        std::string r1 = BuildRegisterInitial(two, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u);
        Check(r1.contains("\r\nSecurity-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062\r\n"), "two ciphers offered: two mechanisms in one Security-Client");
        std::string auth = AuthAka(two, "NONCEXYZ", "CNONCE0123456789", "RESP0000");
        std::string r2 = BuildRegisterProtected(two, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 2, 7449812u, 176466735u, auth);
        Check(r2.contains("\r\nSecurity-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062\r\n"), "the protected REGISTER repeats the initial one's Security-Client (TS 33.203 Annex H)");
        std::string r3 = BuildRegisterProtected(two, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 3, 55555u, 66666u, auth, 45063);
        Check(r3.contains("\r\nSecurity-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=55555; spi-s=66666; port-c=45063; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=55555; spi-s=66666; port-c=45063; port-s=45062\r\n"), "a reregistration's new SPIs and client port in every mechanism");
        two.ealgOffer = {"null", "des-ede3-cbc"};
        std::string r4 = BuildRegisterInitial(two, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u);
        Check(r4.contains("\r\nSecurity-Client: ipsec-3gpp; alg=hmac-sha-1-96; ealg=null; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062, ipsec-3gpp; alg=hmac-sha-1-96; ealg=des-ede3-cbc; spi-c=7449812; spi-s=176466735; port-c=45061; port-s=45062\r\n"), "the list's order is the header's order");
    }

    // ---- protected-leg transport follows Context.transport (SIP_TRANSPORT=udp,
    // or the auto fallback): every protected request's Via says UDP, the
    // challenge's Via stays UDP either way, and TCP is the untouched default.
    {
        Context cu = c;
        cu.transport = "UDP";
        std::string auth = AuthAka(cu, "NONCEXYZ", "CNONCE0123456789", "RESP0000");
        std::string r2u = BuildRegisterProtected(cu, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 2, 7449812u, 176466735u, auth);
        Check(r2u.contains("\r\nVia: SIP/2.0/UDP [2001:db8::db43]:45062;branch=z9hG4bKREGBRANCH123456;rport\r\n"), "protected REGISTER Via follows transport=UDP");
        Check(!r2u.contains("SIP/2.0/TCP"), "no TCP token left in a UDP protected REGISTER");
        Check(BuildSubscribeReg(cu, "SUBCALLID@2001:db8::db43", "STAG1234", "SUBBRANCH0000000000").contains("\r\nVia: SIP/2.0/UDP [2001:db8::db43]:45062;"), "SUBSCRIBE Via follows transport=UDP");
        Check(BuildRegisterInitial(cu, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u).contains("\r\nVia: SIP/2.0/UDP [2001:db8::db43]:5060;"), "initial REGISTER Via is UDP regardless");
        Check(BuildRegisterProtected(c, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 2, 7449812u, 176466735u, auth).contains("\r\nVia: SIP/2.0/TCP [2001:db8::db43]:45062;"), "default transport stays TCP");
    }

    // ---- the REGISTERs of an identity an ISIM holds (imsd::aka::IsimIdentity):
    // every name is the card's — the Request-URI the home domain's, From and
    // To the public identity, the digest's username the private identity,
    // its realm the home domain; the rest of the message is the one pinned
    // above.
    {
        Context ci = c;
        ci.id = *imsd::aka::IsimIdentity(c.id, "001010123456789@private.example.net", "one.example.net", "sip:001010123456789@one.example.net");
        std::string want1(Reg1);
        auto swap = [](std::string& s, std::string_view from, std::string_view to) {
            int n = 0;
            for (std::size_t at = s.find(from); at != std::string::npos; at = s.find(from, at + to.size())) { s.replace(at, from.size(), to); n++; }
            return n;
        };
        Check(swap(want1, "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0", "REGISTER sip:one.example.net SIP/2.0") == 1, "the pinned REGISTER has one Request-URI");
        Check(swap(want1, "<sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>", "<sip:001010123456789@one.example.net>") == 2, "the pinned REGISTER has the public identity in From and To");
        Check(swap(want1, "username=\"001010123456789@ims.mnc001.mcc001.3gppnetwork.org\", realm=\"ims.mnc001.mcc001.3gppnetwork.org\", uri=\"sip:ims.mnc001.mcc001.3gppnetwork.org\"",
                   "username=\"001010123456789@private.example.net\", realm=\"one.example.net\", uri=\"sip:one.example.net\"") == 1, "the pinned REGISTER has one digest");
        Check(!want1.contains("3gppnetwork.org"), "no derived name is left in the expected REGISTER");
        Eq(BuildRegisterInitial(ci, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u), want1, "unprotected REGISTER of an ISIM's identity");

        std::string want2(Reg2);
        swap(want2, "REGISTER sip:ims.mnc001.mcc001.3gppnetwork.org SIP/2.0", "REGISTER sip:one.example.net SIP/2.0");
        swap(want2, "<sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>", "<sip:001010123456789@one.example.net>");
        swap(want2, "username=\"001010123456789@ims.mnc001.mcc001.3gppnetwork.org\", realm=\"ims.mnc001.mcc001.3gppnetwork.org\", uri=\"sip:ims.mnc001.mcc001.3gppnetwork.org\"",
             "username=\"001010123456789@private.example.net\", realm=\"one.example.net\", uri=\"sip:one.example.net\"");
        Check(!want2.contains("3gppnetwork.org"), "no derived name is left in the expected protected REGISTER");
        std::string auth = AuthAka(ci, "NONCEXYZ", "CNONCE0123456789", "RESP0000");
        Eq(BuildRegisterProtected(ci, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 2, 7449812u, 176466735u, auth), want2, "protected REGISTER of an ISIM's identity");
        // the Contact keeps the binding's own user-part: the IMSI here, as in
        // the pinned message (an old state file's shape)
        Check(BuildRegisterInitial(ci, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u).contains("\r\nContact: <sip:001010123456789@[2001:db8::db43]:5060>"), "the Contact is not the public identity");
        // RuriFor with a home domain that is not a derived one
        Eq(RuriFor("+31612345678", ci.id.domain), "sip:+31612345678@one.example.net;user=phone", "RuriFor puts a number at the domain it is given, an ISIM's here");
    }

    // ---- RuriFor variants
    Eq(RuriFor("1233", c.id.domain), "sip:1233;phone-context=ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org;user=phone", "ruri short code");
    Eq(RuriFor("+31612345678", c.id.domain), "sip:+31612345678@ims.mnc001.mcc001.3gppnetwork.org;user=phone", "ruri E.164");
    Eq(RuriFor("0612345678", c.id.domain), "sip:+31612345678@ims.mnc001.mcc001.3gppnetwork.org;user=phone", "ruri Dutch national");
    Eq(RuriFor("0031612345678", c.id.domain), "sip:+31612345678@ims.mnc001.mcc001.3gppnetwork.org;user=phone", "ruri 00 intl");
    // ---- ScPsi: the service centre's PSI is its international number, never a dialled-number guess
    Eq(ScPsi("+31653131313", c.id.domain).value_or(""), "sip:+31653131313@ims.mnc001.mcc001.3gppnetwork.org;user=phone", "the service centre's PSI");
    Check(!ScPsi("0653131313", c.id.domain) && !ScPsi("0032475161616", c.id.domain) && !ScPsi("+", c.id.domain) && !ScPsi("+31 65", c.id.domain) && !ScPsi("+31653131313#", c.id.domain) && !ScPsi("+31*65", c.id.domain), "a national, a 00-prefixed, an empty or a spaced number, or a * or # in it, makes no PSI");

    // ---- SUBSCRIBE (reg event, RFC 3680) — no Python counterpart; pinned
    // against the shape of the other protected in-flow requests
    Eq(BuildSubscribeReg(c, "SUBCALLID@2001:db8::db43", "STAG1234", "SUBBRANCH0000000000"), Subscribe, "reg-event SUBSCRIBE (no aor: temporary IMPU fallback)");
    {
        Context c2 = MakeCtx();
        c2.aor = "sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org";
        std::string sub = BuildSubscribeReg(c2, "SUBCALLID@2001:db8::db43", "STAG1234", "SUBBRANCH0000000000");
        Check(sub.starts_with("SUBSCRIBE sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n"), "reg-event SUBSCRIBE aor R-URI");
        Check(sub.contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>;tag=STAG1234\r\n"), "reg-event SUBSCRIBE aor From");
        Check(sub.contains("\r\nTo: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>\r\n"), "reg-event SUBSCRIBE aor To");
    }
    {
        // no identity learned yet: P-Preferred-Identity is omitted, not "<>"
        Context c3 = MakeCtx();
        c3.ppi.clear();
        Check(!BuildSubscribeReg(c3, "SUBCALLID@2001:db8::db43", "STAG1234", "SUBBRANCH0000000000") .contains("P-Preferred-Identity"), "empty ppi omits P-Preferred-Identity in SUBSCRIBE");
        Dialog d;
        d.ruri = RuriFor("1233", c3.id.domain);
        d.callid = "CID@x"; d.itag = "it"; d.invBranch = "ib";
        Check(!BuildInvite(c3, d, "v=0\r\n", false).contains("P-Preferred-Identity"), "empty ppi omits P-Preferred-Identity in INVITE");
    }

    // ---- INVITE, byte-exact vs Python
    {
        Dialog d;
        d.ruri = RuriFor("1233", c.id.domain);
        d.callid = "CALLID789@2001:db8::db43";
        d.itag = "ITAG123456";
        d.invBranch = "INVBRANCH0000000000";
        Eq(BuildInvite(c, d, Sdp, /*precond=*/false), Invite, "INVITE + AMR-WB SDP offer");
    }

    // ---- From carries our PUBLIC identity, never the IMSI-derived temporary
    //      IMPU once anything better is known (ledger F1: a Telia P-CSCF showed
    //      the reporter's IMSI to the callee). aor > tel: ppi > temp IMPU; the
    //      same URI on every request of the dialog; a UAS signs with the
    //      INVITE's To.
    {
        Dialog d;
        d.ruri = RuriFor("1233", c.id.domain);
        d.callid = "CID@x"; d.itag = "it"; d.invBranch = "ib";
        Context c2 = MakeCtx();
        c2.aor = "sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org";
        std::string inv = BuildInvite(c2, d, "v=0\r\n", false);
        Check(inv.contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>;tag=it\r\n"), "INVITE From is the registered sip: identity when known");
        Check(!inv.contains("001010123456789@ims"), "INVITE never carries the IMSI IMPU once the aor is known");
        Check(inv.contains("\r\nP-Preferred-Identity: <tel:+31611111111>\r\n"), "P-Preferred-Identity unchanged");
        Check(BuildCancel(c2, d).contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>;tag=it\r\n"), "CANCEL From follows");
        Check(BuildAckNon2xx(c2, d, "<sip:x@y>;tag=r").contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>;tag=it\r\n"), "non-2xx ACK From follows");
        d.dialogTo = "<sip:x@y>;tag=r"; d.remoteTarget = "sip:x@[2001:db8::9]:5060";
        Check(BuildAck2xx(c2, d, "ab", "<sip:x@y>;tag=r").contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>;tag=it\r\n"), "2xx ACK From follows");
        Check(BuildInDialog(c2, d, "BYE", 2, "bb").contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org>;tag=it\r\n"), "BYE From follows");
        // only tel: known (pre-aor): the tel: identity, as the pinned INVITE shows
        Check(BuildInvite(c, d, "v=0\r\n", false).contains("\r\nFrom: <tel:+31611111111>;tag=it\r\n"), "INVITE From falls back to the tel: identity");
        // nothing learned yet: the temporary IMPU is all there is
        Context c4 = MakeCtx();
        c4.ppi.clear();
        Check(BuildInvite(c4, d, "v=0\r\n", false).contains("\r\nFrom: <sip:001010123456789@ims.mnc001.mcc001.3gppnetwork.org>;tag=it\r\n"), "INVITE From is the temporary IMPU only before any identity is learned");
        // UAS: the dialog's local URI is the INVITE's To, whatever we registered as
        Dialog du = d;
        du.localUri = "sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org;user=phone";
        Check(BuildInDialog(c4, du, "BYE", 1, "cc").contains("\r\nFrom: <sip:+31611111111@ims.mnc001.mcc001.3gppnetwork.org;user=phone>;tag=it\r\n"), "UAS BYE From is the INVITE's To URI");
    }

    // ---- emergency INVITE: byte-identical to the plain INVITE except the
    // Request-URI and To carry the service URN (RFC 5031 / TS 24.229 5.1.6)
    {
        Dialog d;
        d.ruri = std::string(SosUrn);
        d.callid = "CALLID789@2001:db8::db43";
        d.itag = "ITAG123456";
        d.invBranch = "INVBRANCH0000000000";
        std::string want(Invite);
        auto swap = [&](std::string_view from, std::string_view to) {
            std::size_t at = want.find(from);
            Check(at != std::string::npos, "sos pin template line present");
            if (at != std::string::npos) want.replace(at, from.size(), to);
        };
        swap("INVITE sip:1233;phone-context=ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org;user=phone SIP/2.0\r\n",
             "INVITE urn:service:sos SIP/2.0\r\n");
        swap("To: <sip:1233;phone-context=ims.mnc001.mcc001.3gppnetwork.org@ims.mnc001.mcc001.3gppnetwork.org;user=phone>\r\n",
             "To: <urn:service:sos>\r\n");
        Eq(BuildInvite(c, d, Sdp, /*precond=*/false), want, "emergency INVITE (urn:service:sos)");
    }

    // ---- IsEmergency classification
    Check(IsEmergency("112"), "112 is emergency");
    Check(IsEmergency("911"), "911 is emergency");
    Check(IsEmergency("1 1 2"), "space separators stripped");
    Check(IsEmergency("1-1-2"), "dash separators stripped");
    Check(!IsEmergency("0112"), "prefixed 112 is not emergency");
    Check(!IsEmergency("1120"), "suffixed 112 is not emergency");
    Check(!IsEmergency("+31612345678"), "E.164 number is not emergency");
    Check(!IsEmergency(""), "empty string is not emergency");
    Check(!IsEmergency("199"), "extra number not classified by default");
    {
        std::vector<std::string> extra = {"199", "088"};
        Check(IsEmergency("199", extra), "EMERGENCY_NUMBERS extra matches");
        Check(IsEmergency("088", extra), "second extra matches");
        Check(!IsEmergency("19", extra), "extra requires exact match");
    }

    // ---- in-dialog PRACK/BYE + ACK + CANCEL + 200 (structural checks)
    {
        Dialog d;
        d.ruri = RuriFor("1233", c.id.domain);
        d.callid = "CID@x";
        d.itag = "it";
        d.invBranch = "ib";
        d.dialogTo = "<sip:1233@x>;tag=remote99";
        d.remoteTarget = "sip:termgw@2001:db8::9";
        d.recordRoute = {"<sip:rr1;lr>", "<sip:rr2;lr>"};

        // dialog route = reversed record-route
        Check(DialogRoute(c, d) == "<sip:rr2;lr>, <sip:rr1;lr>", "dialog route reversed");

        const auto hold = BuildReinvite(c, d, 4, "holdbranch", "v=0\r\n");
        Check(hold.starts_with("INVITE sip:termgw@2001:db8::9 SIP/2.0\r\n") &&
              hold.contains("Route: <sip:rr2;lr>, <sip:rr1;lr>\r\n") &&
              hold.contains("To: <sip:1233@x>;tag=remote99\r\n"), "re-INVITE dialog target, tags and route");
        Check(hold.contains("CSeq: 4 INVITE\r\n") && hold.contains("branch=z9hG4bKholdbranch;rport\r\n") &&
              hold.contains("Contact: <sip:") && hold.contains("Security-Verify: ") &&
              hold.ends_with("Content-Type: application/sdp\r\nContent-Length: 5\r\n\r\nv=0\r\n"),
              "re-INVITE branch, CSeq, Contact, security and SDP framing");
        const auto refused = BuildAckNon2xx(c, d, *d.dialogTo, true);
        Check(refused.starts_with("ACK sip:termgw@2001:db8::9 SIP/2.0\r\n") &&
              refused.contains("Route: <sip:rr2;lr>, <sip:rr1;lr>\r\n"), "refused re-INVITE ACK follows dialog route");

        std::array<std::string, 1> rack = {"RAck: 42 1 INVITE"};
        std::string prack = BuildInDialog(c, d, "PRACK", 2, "prbranch", rack);
        Check(prack.starts_with("PRACK sip:termgw@2001:db8::9 SIP/2.0\r\n"), "PRACK request-URI = remote target");
        Check(prack.contains("Route: <sip:rr2;lr>, <sip:rr1;lr>\r\n"), "PRACK dialog route");
        Check(prack.contains("To: <sip:1233@x>;tag=remote99\r\n"), "PRACK To has remote tag");
        Check(prack.contains("CSeq: 2 PRACK\r\n"), "PRACK CSeq");
        Check(prack.contains("RAck: 42 1 INVITE\r\n"), "PRACK RAck");
        Check(prack.ends_with("RAck: 42 1 INVITE\r\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContent-Length: 0\r\n\r\n"), "PRACK: P-Access-Network-Info after its RAck, an empty body");

        std::string bye = BuildInDialog(c, d, "BYE", 3, "byebranch");
        Check(bye.starts_with("BYE sip:termgw@2001:db8::9 SIP/2.0\r\n"), "BYE line");
        Check(bye.ends_with("CSeq: 3 BYE\r\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContent-Length: 0\r\n\r\n"), "BYE: its CSeq, then P-Access-Network-Info");

        std::string ack = BuildAck2xx(c, d, "ackbranch", "<ignored>");
        Check(ack.starts_with("ACK sip:termgw@2001:db8::9 SIP/2.0\r\n"), "ACK 2xx target");
        Check(ack.contains("To: <sip:1233@x>;tag=remote99\r\n"), "ACK 2xx dialog To");
        Check(ack.contains("CSeq: 1 ACK\r\n"), "ACK CSeq 1");

        std::string cancel = BuildCancel(c, d);
        Check(cancel.starts_with(std::format("CANCEL {} SIP/2.0\r\n", d.ruri)), "CANCEL request-URI = ruri");
        Check(cancel.contains("branch=z9hG4bKib;rport\r\n"), "CANCEL reuses INVITE branch");
        Check(cancel.contains("CSeq: 1 CANCEL\r\n"), "CANCEL CSeq copies INVITE");
        // RFC 7315 5.7: the header appears in no ACK and no CANCEL
        Check(!ack.contains("P-Access-Network-Info") && !cancel.contains("P-Access-Network-Info") && !BuildAckNon2xx(c, d, "<sip:x@y>;tag=z").contains("P-Access-Network-Info"), "neither ACK nor the CANCEL carries P-Access-Network-Info");
        // where the cell is not known the in-dialog requests carry none either
        Context n = MakeCtx();
        n.panInfo.clear();
        Check(BuildInDialog(n, d, "PRACK", 2, "prbranch", rack).ends_with("RAck: 42 1 INVITE\r\nContent-Length: 0\r\n\r\n") && BuildInDialog(n, d, "BYE", 3, "byebranch").ends_with("CSeq: 3 BYE\r\nContent-Length: 0\r\n\r\n"), "no cell known: PRACK and BYE without the header");
    }
    {
        // non-2xx ACK uses the INVITE branch + registration route + resp To
        Dialog d;
        d.ruri = "sip:x@y"; d.callid = "CID"; d.itag = "it"; d.invBranch = "ib9";
        std::string ack = BuildAckNon2xx(c, d, "<sip:x@y>;tag=z");
        Check(ack.contains("branch=z9hG4bKib9;rport\r\n"), "non-2xx ACK INVITE branch");
        Check(ack.contains(std::format("Route: {}\r\n", c.route)), "non-2xx ACK registration route");
        Check(ack.contains("To: <sip:x@y>;tag=z\r\n"), "non-2xx ACK echoes response To");
    }
    {
        // The INVITE's sequence number, session interval and Min-SE are the
        // dialog's (1, 1800 and 90 in the pinned INVITE above), and its CANCEL
        // and both ACKs carry the INVITE's number.
        Dialog d;
        d.ruri = "sip:x@y"; d.callid = "CID"; d.itag = "it"; d.invBranch = "ib9";
        d.invCseq = 2; d.sessionExpires = 3600; d.minSe = 2400;
        std::string inv = BuildInvite(c, d, "v=0\r\n", false);
        Check(inv.contains("\r\nCSeq: 2 INVITE\r\n"), "INVITE carries the dialog's sequence number");
        Check(inv.contains("\r\nSession-Expires: 3600;refresher=uac\r\nMin-SE: 2400\r\n"), "INVITE carries the dialog's session interval and Min-SE");
        Check(BuildCancel(c, d).contains("\r\nCSeq: 2 CANCEL\r\n"), "CANCEL copies the INVITE's number");
        Check(BuildAckNon2xx(c, d, "<sip:x@y>;tag=z").contains("\r\nCSeq: 2 ACK\r\n"), "non-2xx ACK copies the INVITE's number");
        Check(BuildAck2xx(c, d, "ab", "<sip:x@y>;tag=z").contains("\r\nCSeq: 2 ACK\r\n"), "2xx ACK copies the INVITE's number");
    }

    // ---- 200 OK response echoes the request's dialog headers, in order
    {
        std::string req =
            "BYE sip:me@here SIP/2.0\r\n"
            "Via: SIP/2.0/TCP [a::1]:45061;branch=z9hG4bKother\r\n"
            "From: <sip:them@far>;tag=T\r\n"
            "To: <sip:me@here>;tag=M\r\n"
            "Call-ID: xyz@far\r\n"
            "CSeq: 7 BYE\r\n"
            "Content-Length: 0\r\n\r\n";
        std::string r = BuildResponse200(c, req);
        Check(r.starts_with("SIP/2.0 200 OK\r\n"), "200 status line");
        Check(r.contains("Via: SIP/2.0/TCP [a::1]:45061;branch=z9hG4bKother\r\n"), "200 echoes Via");
        Check(r.contains("Call-ID: xyz@far\r\n"), "200 echoes Call-ID");
        Check(r.contains("CSeq: 7 BYE\r\n"), "200 echoes CSeq");
        Check(r.ends_with("CSeq: 7 BYE\r\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContent-Length: 0\r\n\r\n"), "200 to a BYE: P-Access-Network-Info after the echoed five, an empty body");
        // with an SDP answer: our Contact + application/sdp appear
        std::string r2 = BuildResponse200(c, req, Sdp);
        Check(r2.contains("Content-Type: application/sdp\r\n"), "200 w/ SDP content-type");
        Check(r2.contains("Contact: <sip:001010123456789@[2001:db8::db43]:45062>\r\n"), "200 w/ SDP includes our Contact");
        Check(r2.ends_with(Sdp), "200 w/ SDP body");
        Check(r2.contains("CSeq: 7 BYE\r\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContact: "), "200 w/ SDP: P-Access-Network-Info before our Contact");
        // TS 24.229 5.1.2A.1.1, 5.1.2A.2: "(except CANCEL responses)"
        std::string cancelReq = req;
        cancelReq.replace(0, 3, "CANCEL");
        cancelReq.replace(cancelReq.find("CSeq: 7 BYE"), 11, "CSeq: 7 CANCEL");
        Check(BuildResponse200(c, cancelReq).ends_with("CSeq: 7 CANCEL\r\nContent-Length: 0\r\n\r\n"), "200 to a CANCEL: no P-Access-Network-Info");
        Context n = MakeCtx();
        n.panInfo.clear();
        Check(BuildResponse200(n, req).ends_with("CSeq: 7 BYE\r\nContent-Length: 0\r\n\r\n") && !BuildResponse200(n, req, Sdp).contains("P-Access-Network-Info"), "no cell known: the 200 without the header");
    }

    // ---- s53 oracle diff: UUID Contact user-part + User-Agent ------------
    {
        Context c = MakeCtx();
        c.contactUser = "029dd36c-857c-4270-ad7f-0ae70d31d50f";
        c.userAgent = "Fairphone_Fairphone 6_FP6.QREL.16.82.0";
        std::string r1 = BuildRegisterInitial(c, "cid@h", "ft", "br", 1, 2);
        Check(r1.contains("Contact: <sip:029dd36c-857c-4270-ad7f-0ae70d31d50f@" "[2001:db8::db43]:5060>"), "reg1 Contact carries contactUser, not the IMSI");
        Check(!r1.contains("sip:001010123456789@[2001:db8::db43]"), "reg1 has no IMSI-user Contact when contactUser set");
        Check(r1.contains("From: <sip:001010123456789@ims.mnc001.mcc001"), "reg1 From/AOR stays the IMSI IMPU");
        Check(r1.contains("User-Agent: Fairphone_Fairphone 6_FP6.QREL.16.82.0\r\n"), "reg1 User-Agent emitted");
        std::string r2 = BuildRegisterProtected(c, "cid@h", "ft", "br", 2, 1, 2, "Authorization: x");
        Check(r2.contains("Contact: <sip:029dd36c-857c-4270-ad7f-0ae70d31d50f@" "[2001:db8::db43]:45062>"), "reg2 Contact carries contactUser at the protected port");
        Check(r2.contains("User-Agent: Fairphone_Fairphone 6_FP6.QREL.16.82.0\r\n"), "reg2 User-Agent emitted");
        c.userAgent.clear();
        Check(!BuildRegisterInitial(c, "cid@h", "ft", "br", 1, 2) .contains("User-Agent:"), "empty userAgent omits the header");
    }

    // ---- SMS over IP: the Contact tag, the MESSAGE both ways, a 488
    {
        Context cs = MakeCtx();
        cs.smsOverIp = true;
        std::string r1 = BuildRegisterInitial(cs, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u);
        Check(r1.contains("\r\nContact: <sip:001010123456789@[2001:db8::db43]:5060>;+sip.instance=\"<urn:gsma:imei:35999999-000000-1>\";+g.3gpp.icsi-ref=\"urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel\";+g.3gpp.smsip;expires=600000\r\n"), "smsOverIp: +g.3gpp.smsip after the ICSI in the REGISTER Contact");
        Check(!Reg1.contains("smsip") && !BuildRegisterInitial(c, "REGCALLID@2001:db8::db43", "FTAG5678", "REGBRANCH123456", 7449812u, 176466735u).contains("smsip"), "the tag is off by default");
        Check(!BuildInvite(cs, Dialog{RuriFor("1233", cs.id.domain), "CID@x", "it", "ib"}, "v=0\r\n", false).contains("smsip"), "the INVITE Contact never carries it");

        auto rp = imsd::util::FromHex("002a0007911356131313f31711000b916407281553f80000aa0ae8329bfd4697d9ec37");
        Check(rp && rp->size() == 35, "the RP-DATA fixture");
        std::string msg = BuildMessageSms(c, RuriFor("+31653131313", c.id.domain), "MSGCALLID@2001:db8::db43", "MTAG1234", "MSGBRANCH0000000000", *rp);
        const std::string wantHead =
            "MESSAGE sip:+31653131313@ims.mnc001.mcc001.3gppnetwork.org;user=phone SIP/2.0\r\n"
            "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKMSGBRANCH0000000000;rport\r\n"
            "Max-Forwards: 70\r\n"
            "Route: <sip:[2001:db8::105]:6000;lr>\r\n"
            "From: <tel:+31611111111>;tag=MTAG1234\r\n"
            "To: <sip:+31653131313@ims.mnc001.mcc001.3gppnetwork.org;user=phone>\r\n"
            "Call-ID: MSGCALLID@2001:db8::db43\r\n"
            "CSeq: 1 MESSAGE\r\n"
            "P-Preferred-Identity: <tel:+31611111111>\r\n"
            "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
            "Security-Verify: ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=86438593; spi-s=86438592; port-c=33421; port-s=6000\r\n"
            "Proxy-Require: sec-agree\r\n"
            "Require: sec-agree\r\n"
            "Content-Type: application/vnd.3gpp.sms\r\n"
            "Content-Length: 35\r\n"
            "\r\n";
        Eq(msg.substr(0, wantHead.size()), wantHead, "MESSAGE with an RP-DATA to the service centre");
        Check(msg.size() == wantHead.size() + 35 && std::equal(rp->begin(), rp->end(), msg.begin() + static_cast<std::ptrdiff_t>(wantHead.size()), [](std::uint8_t b, char ch) { return b == static_cast<std::uint8_t>(ch); }), "the RP-DATA bytes follow the headers verbatim");
        Check(!msg.contains("Contact:"), "no Contact in a MESSAGE (RFC 3428)");

        std::vector<std::uint8_t> ack = {0x02, 0x11, 0x41, 0x02, 0x00, 0x00};
        std::string rep = BuildMessageSms(c, "sip:ipsmgw.ims.mnc001.mcc001.3gppnetwork.org", "RPTCALLID@2001:db8::db43", "RTAG", "RBRANCH", ack, "abc123@ipsmgw");
        const std::string wantRep =
            "MESSAGE sip:ipsmgw.ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\n"
            "Via: SIP/2.0/TCP [2001:db8::db43]:45062;branch=z9hG4bKRBRANCH;rport\r\n"
            "Max-Forwards: 70\r\n"
            "Route: <sip:[2001:db8::105]:6000;lr>\r\n"
            "From: <tel:+31611111111>;tag=RTAG\r\n"
            "To: <sip:ipsmgw.ims.mnc001.mcc001.3gppnetwork.org>\r\n"
            "Call-ID: RPTCALLID@2001:db8::db43\r\n"
            "CSeq: 1 MESSAGE\r\n"
            "In-Reply-To: abc123@ipsmgw\r\n"
            "P-Preferred-Identity: <tel:+31611111111>\r\n"
            "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
            "Security-Verify: ipsec-3gpp; q=0.1; alg=hmac-sha-1-96; ealg=aes-cbc; spi-c=86438593; spi-s=86438592; port-c=33421; port-s=6000\r\n"
            "Proxy-Require: sec-agree\r\n"
            "Require: sec-agree\r\n"
            "Content-Type: application/vnd.3gpp.sms\r\n"
            "Content-Length: 6\r\n"
            "\r\n";
        Eq(rep.substr(0, wantRep.size()), wantRep, "delivery report: the MESSAGE to the IP-SM-GW, In-Reply-To after the CSeq, the header block whole");
        Check(rep.size() == wantRep.size() + ack.size() && std::equal(ack.begin(), ack.end(), rep.begin() + static_cast<std::ptrdiff_t>(wantRep.size()), [](std::uint8_t b, char ch) { return b == static_cast<std::uint8_t>(ch); }), "delivery report: the RP-ACK bytes follow the headers verbatim");
        Check(!rep.contains("Contact:"), "no Contact in a delivery report either");

        const std::string inbound =
            "MESSAGE sip:me@[2001:db8::db43]:45062 SIP/2.0\r\n"
            "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
            "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw0\r\n"
            "From: <sip:ipsmgw@ims>;tag=N1\r\n"
            "To: <sip:me@ims>\r\n"
            "Call-ID: in1@net\r\n"
            "CSeq: 9 MESSAGE\r\n"
            "Content-Length: 0\r\n\r\n";
        Context noCell = MakeCtx();
        noCell.panInfo.clear();
        Eq(BuildResponse(noCell, inbound, 488, "Not Acceptable Here", "T488"),
           "SIP/2.0 488 Not Acceptable Here\r\n"
           "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
           "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw0\r\n"
           "From: <sip:ipsmgw@ims>;tag=N1\r\n"
           "To: <sip:me@ims>;tag=T488\r\n"
           "Call-ID: in1@net\r\n"
           "CSeq: 9 MESSAGE\r\n"
           "Content-Length: 0\r\n\r\n", "a 488 for an inbound MESSAGE echoes every Via and tags To");
        Eq(BuildResponse(c, inbound, 488, "Not Acceptable Here", "T488"),
           "SIP/2.0 488 Not Acceptable Here\r\n"
           "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
           "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw0\r\n"
           "From: <sip:ipsmgw@ims>;tag=N1\r\n"
           "To: <sip:me@ims>;tag=T488\r\n"
           "Call-ID: in1@net\r\n"
           "CSeq: 9 MESSAGE\r\n"
           "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
           "Content-Length: 0\r\n\r\n", "and where the cell is known, P-Access-Network-Info after its CSeq");
        const std::string tagged = "MESSAGE sip:me@ims SIP/2.0\r\nVia: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet2\r\nFrom: <sip:ipsmgw@ims>;tag=N2\r\nTo: <sip:me@ims>;tag=had\r\nCall-ID: in2@net\r\nCSeq: 1 MESSAGE\r\nContent-Length: 0\r\n\r\n";
        Check(BuildResponse(c, tagged, 200, "OK", "unused").contains("\r\nTo: <sip:me@ims>;tag=had\r\n"), "a To that already carries a tag is echoed as it is");
        // the 400 to a request whose datagram ended before its body did (RFC 3261 18.3), built from what imsd::sip::CutShortRequest gives of it
        {
            std::string cut = inbound;
            cut.replace(cut.find("Content-Length: 0"), 17, "Content-Length: 12");
            const std::string head = imsd::sip::CutShortRequest(cut + "seven b").value_or("");
            Check(!head.empty(), "an inbound MESSAGE with seven body bytes of twelve is a request cut short");
            // the To tag below was made apart from imsd's MD5: Python's hashlib over the secret and the header section with its empty line, the first sixteen digits
            const std::string_view secret = "run-secret-of-16";
            Eq(BuildBadRequest(head, secret),
               "SIP/2.0 400 Bad Request\r\n"
               "Via: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
               "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw0\r\n"
               "From: <sip:ipsmgw@ims>;tag=N1\r\n"
               "To: <sip:me@ims>;tag=d930d9cad06d5cba\r\n"
               "Call-ID: in1@net\r\n"
               "CSeq: 9 MESSAGE\r\n"
               "Content-Length: 0\r\n\r\n", "its 400 echoes every Via and tags To with sixteen hex digits of the MD5 of the secret and the header section");
            Eq(BuildBadRequest(imsd::sip::CutShortRequest(cut + "s").value_or(""), secret), BuildBadRequest(head, secret), "the same request cut short elsewhere draws the same 400, tag and all");
            Check(!BuildBadRequest(head, secret).contains("P-Access-Network-Info"), "the 400 is built without the registration's context: no P-Access-Network-Info");
            const auto toTag = [](std::string_view r) { const std::size_t at = r.find(";tag=", r.find("\r\nTo: ")); return r.substr(at, r.find("\r\n", at) - at); };
            const std::string r1 = BuildBadRequest(head, secret);
            std::string other = cut;
            other.replace(other.find("in1@net"), 7, "in2@net");
            const std::string r2 = BuildBadRequest(imsd::sip::CutShortRequest(other + "seven b").value_or(""), secret);
            Check(r2.contains("\r\nCall-ID: in2@net\r\n") && toTag(r2).size() == 5 + 16 && toTag(r2) != toTag(r1), "another request draws another tag, of sixteen digits too");
            const std::string r3 = BuildBadRequest(head, "another-secret-16");
            Check(toTag(r3).size() == 5 + 16 && toTag(r3) != toTag(r1), "and the same request under another secret draws another tag");
            std::string had = tagged;
            had.replace(had.find("Content-Length: 0"), 17, "Content-Length: 12");
            Check(BuildBadRequest(imsd::sip::CutShortRequest(had + "seven b").value_or(""), secret).contains("\r\nTo: <sip:me@ims>;tag=had\r\n"), "and the 400 echoes a To that already carries a tag as it is");
        }
        // a request whose header names come in compact form (RFC 3261 7.3.3): the finals echo them under the long names
        const std::string compact =
            "MESSAGE sip:me@[2001:db8::db43]:45062 SIP/2.0\r\n"
            "v: SIP/2.0/UDP [2001:db8::105]:6000;branch=z9hG4bKnet1\r\n"
            "V: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw0\r\n"
            "f: <sip:ipsmgw@ims>;tag=N1\r\n"
            "t: <sip:me@ims>\r\n"
            "i: in1@net\r\n"
            "CSeq: 9 MESSAGE\r\n"
            "l: 0\r\n\r\n";
        Eq(BuildResponse(c, compact, 488, "Not Acceptable Here", "T488"), BuildResponse(c, inbound, 488, "Not Acceptable Here", "T488"), "a 488 for a MESSAGE in compact form is the one for its long form");
        Eq(BuildResponse200(c, compact), BuildResponse200(c, inbound), "the hop-by-hop 200 for a request in compact form is the one for its long form");
        Check(BuildResponse200(c, compact).contains("\r\nFrom: <sip:ipsmgw@ims>;tag=N1\r\nTo: <sip:me@ims>\r\nCall-ID: in1@net\r\nCSeq: 9 MESSAGE\r\n"), "with its `f:`, `t:` and `i:` under the long names");
        // BuildInviteResponse reads the same names: an INVITE in compact form gets the responses of its long form
        const std::string invite =
            "INVITE sip:me@[2001:db8::db43]:45062 SIP/2.0\r\n"
            "Via: SIP/2.0/TCP [2001:db8::105]:6000;branch=z9hG4bKnet3\r\n"
            "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw3\r\n"
            "Record-Route: <sip:[2001:db8::105]:6000;lr>\r\n"
            "From: <sip:caller@ims>;tag=N3\r\n"
            "To: <sip:me@ims>\r\n"
            "Call-ID: call3@net\r\n"
            "CSeq: 1 INVITE\r\n"
            "Content-Length: 0\r\n\r\n";
        const std::string compactInvite =
            "INVITE sip:me@[2001:db8::db43]:45062 SIP/2.0\r\n"
            "v: SIP/2.0/TCP [2001:db8::105]:6000;branch=z9hG4bKnet3\r\n"
            "V: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw3\r\n"
            "Record-Route: <sip:[2001:db8::105]:6000;lr>\r\n"
            "f: <sip:caller@ims>;tag=N3\r\n"
            "t: <sip:me@ims>\r\n"
            "i: call3@net\r\n"
            "CSeq: 1 INVITE\r\n"
            "l: 0\r\n\r\n";
        Eq(BuildInviteResponse(noCell, invite, 180, "Ringing", "T180"),
           "SIP/2.0 180 Ringing\r\n"
           "Via: SIP/2.0/TCP [2001:db8::105]:6000;branch=z9hG4bKnet3\r\n"
           "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw3\r\n"
           "Record-Route: <sip:[2001:db8::105]:6000;lr>\r\n"
           "From: <sip:caller@ims>;tag=N3\r\n"
           "To: <sip:me@ims>;tag=T180\r\n"
           "Call-ID: call3@net\r\n"
           "CSeq: 1 INVITE\r\n"
           "Contact: <sip:001010123456789@[2001:db8::db43]:45062>\r\n"
           "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, REFER\r\n"
           "Content-Length: 0\r\n\r\n", "a 180 for an INVITE echoes every Via and the Record-Route, tags To and carries our Contact and Allow");
        const std::string ringing = BuildInviteResponse(c, invite, 180, "Ringing", "T180");
        Eq(ringing,
           "SIP/2.0 180 Ringing\r\n"
           "Via: SIP/2.0/TCP [2001:db8::105]:6000;branch=z9hG4bKnet3\r\n"
           "Via: SIP/2.0/UDP [2001:db8::77]:5060;branch=z9hG4bKgw3\r\n"
           "Record-Route: <sip:[2001:db8::105]:6000;lr>\r\n"
           "From: <sip:caller@ims>;tag=N3\r\n"
           "To: <sip:me@ims>;tag=T180\r\n"
           "Call-ID: call3@net\r\n"
           "CSeq: 1 INVITE\r\n"
           "Contact: <sip:001010123456789@[2001:db8::db43]:45062>\r\n"
           "Allow: INVITE, ACK, BYE, CANCEL, OPTIONS, PRACK, UPDATE, MESSAGE, REFER\r\n"
           "P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\n"
           "Content-Length: 0\r\n\r\n", "and where the cell is known, P-Access-Network-Info after them");
        {
            const std::array<std::string, 2> reliable = {"Require: 100rel", "RSeq: 1"};
            Check(BuildInviteResponse(c, invite, 180, "Ringing", "T180", std::nullopt, reliable).ends_with("Require: 100rel\r\nRSeq: 1\r\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContent-Length: 0\r\n\r\n"), "a reliable 180: P-Access-Network-Info after its Require and RSeq");
            Check(BuildInviteResponse(c, invite, 100, "Trying", "unused").ends_with("CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), "a 100 Trying carries none");
            Check(BuildInviteResponse(c, invite, 486, "Busy Here", "T486").ends_with("CSeq: 1 INVITE\r\nP-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContent-Length: 0\r\n\r\n"), "and a 486");
            Check(BuildInviteResponse(c, invite, 200, "OK", "T200", "v=0\r\n").ends_with("P-Access-Network-Info: 3GPP-E-UTRAN-FDD;utran-cell-id-3gpp=0010112340ABCDE0\r\nContent-Type: application/sdp\r\nContent-Length: 5\r\n\r\nv=0\r\n"), "and a 200 with its answer, before the Content-Type");
            Check(!BuildInviteResponse(noCell, invite, 100, "Trying", "unused").contains("P-Access-Network-Info") && !BuildInviteResponse(noCell, invite, 200, "OK", "T200", "v=0\r\n").contains("P-Access-Network-Info"), "no cell known: a 100 and a 200 without the header");
            Check(BuildInviteResponse(noCell, invite, 180, "Ringing", "T180", std::nullopt, reliable).ends_with("Require: 100rel\r\nRSeq: 1\r\nContent-Length: 0\r\n\r\n") && BuildInviteResponse(noCell, invite, 486, "Busy Here", "T486").ends_with("CSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n"), "no cell known: a reliable 180 and a 486 without it");
            // the exception is for a response to a CANCEL, not for one to a request that names the method
            std::string allowing = invite;
            allowing.insert(allowing.find("Content-Length:"), "Allow: INVITE, ACK, CANCEL, BYE\r\n");
            Check(BuildInviteResponse(c, allowing, 180, "Ringing", "T180") == ringing, "an INVITE whose Allow names CANCEL is answered like any other");
        }
        Eq(BuildInviteResponse(c, compactInvite, 180, "Ringing", "T180"), ringing, "a 180 for an INVITE in compact form is the one for its long form");
        Eq(BuildInviteResponse(c, compactInvite, 486, "Busy Here", "T486"), BuildInviteResponse(c, invite, 486, "Busy Here", "T486"), "and so is a 486");
        Check(BuildInviteResponse(c, invite, 486, "Busy Here", "T486").contains("\r\nTo: <sip:me@ims>;tag=T486\r\n") && !BuildInviteResponse(c, invite, 486, "Busy Here", "T486").contains("Record-Route"), "a 486 tags To and returns no Record-Route");
        {
            const std::string body = "hi\r\nVia: SIP/2.0/UDP 192.0.2.66;branch=z9hG4bKx";
            const std::string tail = "Content-Length: 0\r\n\r\n";
            std::string bodied = inbound;
            bodied.replace(bodied.size() - tail.size(), tail.size(), std::format("Content-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}", body.size(), body));
            const std::string r = BuildResponse(c, bodied, 200, "OK", "T200");
            Check(imsd::sip::Headers(r, "Via").size() == 2 && !r.contains("192.0.2.66"), "a body line that starts with Via: is no Via: the final echoes the header section's two only");
        }
    }

    if (Failures == 0) std::println("Messages: all tests passed");
    return Failures != 0;   // not the count: `crafter-build test` takes an exit status of 77 for a skipped suite, and an exit status keeps 8 bits
}
