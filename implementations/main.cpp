// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

/*
imsd — the userspace IMS/VoLTE daemon (control plane).

Owns net.catcrafts.IMS1 on the system bus with the project's frozen D-Bus ABI
(AGENTS.md §8.1) and drives it with the engine core: register on the IMS PDN (by default the
identity the card's ISIM holds, else the one derived from the IMSI; AKA in that
ISIM, else in the USIM; IPsec sec-agree, fresh or warm-resume, with a keepalive
re-REGISTER refresh),
run outgoing and incoming calls through the Imsd:Engine call machine (inbound
INVITEs on the protected-port listeners become ringing calls a dialer answers
via Accept), spawn one imsd-media data-plane process per answered call, and
since 1.2.0 send and take short messages over IMS (AGENTS.md §7.9: the SIP
MESSAGE with an RP-DATA, the Messaging interface on the same object).
ImsdBus gates call control and messaging through polkit. The GLib-free
core supplies messages, digests, SA commands and call-state decisions.

Threads: a dedicated engine thread runs the SIP loop (blocking framed recv,
protected-port listeners, media reaping, keepalive); the GLib main loop owns
the bus. D-Bus method calls push commands to the engine queue; engine events
reach the bus via g_idle_add, where the calls table + status snapshot live
(touched only on the main thread). The Messaging interface's Subscribe keeps
its subscriber set on the main thread too.

  --service   detect the modem and prepare the matching backend
  --session   own the name on the session bus (development; no policy, no
              polkit)
  --check-usim   probe the MediaTek SoC plugin's USIM without sending a challenge
  With IMSD_BACKEND=mtk-soc (legacy mt6293):
  --check-transport   verify Gen93 management transport before activation
  --check-bearer      exercise the IMS bearer and routes without SIP
  --gen93             use Gen93 activation instead of the default AT path
  --wait-ready        wait for MediaTek SoC readiness before one normal startup
*/

#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <ifaddrs.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <pthread.h>
#include <pwd.h>
#include <signal.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

import std;
import Imsd;
import ImsdBus;

#include "io.hpp"
#include "qcom/backend.hpp"

#include "mtk/backend.hpp"
#include "mtk/card.hpp"
#include "network/xfrm.hpp"
#include "pipewire-targets.hpp"
#include "mm/ims-provider.hpp"

namespace {

using imsd::EnvOr;
using imsd::ProcResult;
using imsd::RunCapture;
using imsd::RunCmd;

// ---- static config (env-overridable, same knobs as imsd.py) ---------------
constexpr const char* Version = "1.2.7";
constexpr const char* BusName = "net.catcrafts.IMS1";
constexpr const char* ObjPath = "/net/catcrafts/IMS1";
constexpr const char* Iface = "net.catcrafts.IMS1";
constexpr const char* MessagingIface = "net.catcrafts.IMS1.Messaging";
constexpr int PortUc = imsd::util::PortUc;
constexpr int PortUs = imsd::util::PortUs;
constexpr int PortUcNext = imsd::util::PortUcNext;
constexpr int InitPort = 5060;

std::string SelfDir;  // dir of argv[0], for locating imsd-media

// Set before the bus and engine threads start. On MT6293 the private
// registration milestones replace the detailed SIP and subscriber logs.
bool NativePdn = false;
void Log(std::string_view m) {
    if (NativePdn) return;
    std::println("imsd: {}", m);
    std::fflush(stdout);
}

bool Is6(std::string_view a) { return a.contains(':'); }

// argv as one journal line with key material (the "0x…" tokens) masked.
std::string RedactKeys(const std::vector<std::string>& argv) {
    std::string s;
    for (const auto& a : argv) {
        if (!s.empty()) s += ' ';
        s += a.starts_with("0x") ? "<key>" : a;
    }
    return s;
}

// imsd's own xfrm entries out of the kernel, each by its key (the
// OwnXfrmDeleteCommands list — never `ip xfrm … flush`: another IPsec user's
// entries, a policy-based VPN's, stay, §12); a delete that fails (an entry
// gone between the read and the delete) is logged and the rest go on. At
// file scope, as LoadHolds and PersistHolds are: the Engine and main() both
// run it (main() through RemoveDeadPair).
bool RunOwnXfrmDeletes(const std::vector<std::vector<std::string>>& cmds) {
    bool clean = true;
    for (auto& cmd : cmds) {
        int rc = RunCmd(cmd);
        if (rc != 0) {
            clean = false;
            Log(std::format("{} -> rc {}", RedactKeys(cmd), rc));
        }
    }
    return clean;
}

// The kernel's SA pair when nothing can resume it and no fresh registration
// replaces it, and whatever else of imsd's own is left (a policy-less state
// on the UE's address): taken out by exact key, as the SA setup takes imsd's
// previous pair out (RunOwnXfrmDeletes — nothing else in the kernel is
// touched, §12), so the next bring-up finds nothing to resume. Run by the
// no-target bring-up and by main()'s idle before the bus name.
bool RemoveDeadPair(std::string_view local) {
    auto state = RunCapture({"ip", "xfrm", "state"});
    auto policy = RunCapture({"ip", "xfrm", "policy"});
    auto cmds = imsd::ipsec::OwnXfrmDeleteCommands(state.out, policy.out, local);
    if (cmds.empty()) return state.rc == 0 && policy.rc == 0;
    if (auto peer = imsd::ipsec::SaPeer(policy.out)) Log(std::format("the SA pair to {} is nothing to resume: removing it", *peer));
    else Log(std::format("{} xfrm entr{} of imsd's own with no pair to resume: removing them", cmds.size(), cmds.size() == 1 ? "y" : "ies"));
    return RunOwnXfrmDeletes(cmds) && state.rc == 0 && policy.rc == 0;
}

// ---- small text extractors (401 and subscription header params) -------

std::optional<std::string> QuotedAfter(std::string_view text, std::string_view key) {
    std::size_t at = text.find(key);
    if (at == std::string_view::npos) return std::nullopt;
    std::size_t start = at + key.size();
    std::size_t end = text.find('"', start);
    if (end == std::string_view::npos) return std::nullopt;
    return std::string(text.substr(start, end - start));
}

std::optional<long> IntAfter(std::string_view text, std::string_view key) {
    std::size_t at = text.find(key);
    if (at == std::string_view::npos) return std::nullopt;
    std::size_t i = at + key.size();
    std::size_t start = i;
    while (i < text.size() && text[i] >= '0' && text[i] <= '9') i++;
    if (i == start) return std::nullopt;
    long v = 0;
    std::from_chars(text.data() + start, text.data() + i, v);
    return v;
}

// Whether two identities are the same three names.
bool SameNames(const imsd::aka::Identity& a, const imsd::aka::Identity& b) {
    return a.impi == b.impi && a.domain == b.domain && a.impu == b.impu;
}

// The UE address on the ims PDN when LOCAL is not given: a global IPv6 on
// <dev> that is neither temporary nor RA-derived (`dynamic`) — the one
// ims-pdn-up.sh assigned from ModemManager — else the first non-temporary
// one, else the first. The kernel lists the temporary (privacy) address
// first, and registering on it binds Contact, Via and the SAs to an address
// that is deprecated after a day and removed after two (ims ledger F18).
std::optional<std::string> DetectLocal(const std::string& dev) {
    auto r = RunCapture({"ip", "-6", "addr", "show", "dev", dev, "scope", "global"});
    std::optional<std::string> first, nonTemporary, assigned;
    std::size_t pos = 0;
    while ((pos = r.out.find("inet6 ", pos)) != std::string::npos) {
        std::size_t start = pos + 6;
        pos = start;
        std::size_t eol = r.out.find('\n', start);
        if (eol == std::string::npos) eol = r.out.size();
        std::size_t slash = r.out.find('/', start);
        if (slash == std::string::npos || slash > eol) continue;
        std::string addr = r.out.substr(start, slash - start);
        std::string_view flags = std::string_view(r.out).substr(slash, eol - slash);
        bool temporary = flags.contains(" temporary");
        bool dynamic = flags.contains(" dynamic");
        if (!first) first = addr;
        if (!temporary && !nonTemporary) nonTemporary = addr;
        if (!temporary && !dynamic && !assigned) assigned = addr;
    }
    if (assigned) return assigned;
    if (nonTemporary) return nonTemporary;
    return first;
}

// Whether `addr` is configured on `dev` now. Compared as bytes, so any
// spelling of the address matches; when the interface list cannot be read
// only a managed PDN requires positive confirmation.
bool OnLink(const std::string& dev, const std::string& addr) {
    int fam = Is6(addr) ? AF_INET6 : AF_INET;
    unsigned char want[16] = {};
    if (inet_pton(fam, addr.c_str(), want) != 1) return false;
    ifaddrs* ifs = nullptr;
    if (getifaddrs(&ifs) != 0) return !NativePdn;
    bool found = false;
    for (ifaddrs* i = ifs; i && !found; i = i->ifa_next) {
        if (!i->ifa_addr || i->ifa_addr->sa_family != fam || dev != i->ifa_name) continue;
        const void* have = fam == AF_INET6 ? static_cast<const void*>(&reinterpret_cast<sockaddr_in6*>(i->ifa_addr)->sin6_addr)
                                           : static_cast<const void*>(&reinterpret_cast<sockaddr_in*>(i->ifa_addr)->sin_addr);
        found = std::memcmp(have, want, fam == AF_INET6 ? 16 : 4) == 0;
    }
    freeifaddrs(ifs);
    return found;
}

// The account whose PipeWire session carries call audio: AUDIO_USER when
// it names an account, else logind's seat0 session (`loginctl show-seat
// seat0` -> `show-session`) when that is a user session — not phrog's
// greeter — with a PipeWire socket. imsd-media gets the answer as
// AUDIO_USER. As packaged (root, on the system bus) imsd resolves it at
// start, so a wrong name or a missing session is in the journal before the
// first call rather than after two silent rounds of trial (alyx report 14,
// 2026-09-20), and again when a call's media starts, because the answer
// changes when someone logs in.
struct AudioSession { std::string name; unsigned uid = 0; std::string how; };

std::string LoginctlProp(std::string_view text, std::string_view key) {
    for (auto line : std::views::split(text, '\n')) {
        std::string_view l(line);
        if (l.size() > key.size() && l.starts_with(key) && l[key.size()] == '=') return std::string(l.substr(key.size() + 1));
    }
    return {};
}

AudioSession ResolveAudioSession() {
    AudioSession s;
    passwd pw{};
    passwd* res = nullptr;
    char buf[4096];
    std::string want = EnvOr("AUDIO_USER", "");
    if (!want.empty()) {
        if (getpwnam_r(want.c_str(), &pw, buf, sizeof buf, &res) == 0 && res) {
            s.name = want; s.uid = res->pw_uid; s.how = "AUDIO_USER";
            return s;
        }
        Log(std::format("AUDIO_USER '{}' is not an account; using logind's seat0 session instead", want));
    }
    auto seat = RunCapture({"loginctl", "show-seat", "seat0", "-p", "ActiveSession", "--value"});
    std::string id = seat.out;
    while (!id.empty() && (id.back() == '\n' || id.back() == ' ')) id.pop_back();
    if (seat.rc != 0 || id.empty()) { s.how = "no session on seat0"; return s; }
    auto sess = RunCapture({"loginctl", "show-session", id, "-p", "Name", "-p", "Class", "-p", "User"});
    std::string name = LoginctlProp(sess.out, "Name"), cls = LoginctlProp(sess.out, "Class"), uid = LoginctlProp(sess.out, "User");
    unsigned u = 0;
    auto [end, err] = std::from_chars(uid.data(), uid.data() + uid.size(), u);
    if (sess.rc != 0 || name.empty() || err != std::errc{} || end != uid.data() + uid.size()) { s.how = std::format("seat0 session {} not readable", id); return s; }
    if (!cls.starts_with("user")) { s.how = std::format("seat0 session {} is {}'s {} session, nobody logged in", id, name, cls); return s; }
    std::error_code ec;
    std::string remote = EnvOr("IMSD_AUDIO_REMOTE", "");
    if (remote.empty()) remote = "pipewire-0";
    if (!std::filesystem::exists(std::format("/run/user/{}/{}", u, remote), ec)) { s.how = std::format("seat0 session {} ({}) has no PipeWire socket in /run/user/{}", id, name, u); return s; }
    s.name = name; s.uid = u; s.how = std::format("logind seat0 session {}", id);
    return s;
}

std::string AudioSessionLine(const AudioSession& s) {
    if (!s.name.empty()) return std::format("audio session: {} (uid {}, {})", s.name, s.uid, s.how);
    return std::format("audio session: none — {}", s.how);
}

void LogAudioSession() {
    AudioSession s = ResolveAudioSession();
    Log(AudioSessionLine(s) + (s.name.empty() ? "; looked up again at each call, set AUDIO_USER to pin one" : ""));
}

// The P-CSCF a fresh registration goes to, from the environment: PCSCF=
// when set (one address, any spelling — a list is left as it came and
// refused at bring-up), else the first address of PCSCF_DISCOVERED=, the
// list the bring-up read from the PDN's PCO (comma-separated IPv6, PCO
// order). `discovered` and `rejected` get the list and what was not an
// IPv6 literal, for the caller's log lines.
std::string FreshPcscfFromEnv(std::vector<std::string>* discovered = nullptr, std::vector<std::string>* rejected = nullptr) {
    std::string configured = imsd::util::CanonicalAddr(EnvOr("PCSCF", ""));
    std::vector<std::string> list = imsd::util::ParseAddressList(EnvOr("PCSCF_DISCOVERED", ""), rejected);
    if (discovered) *discovered = list;
    if (!configured.empty()) return configured;
    return list.empty() ? std::string() : list.front();
}

// The no-target bring-up's two outcomes, told apart by the script's word in
// /run/imsd.env (§7.3). The PCO naming no P-CSCF is a fact
// (PCSCF_DISCOVERY=none): a daemon with nothing to resume idles on it until
// a boot or a start. A reader that did not answer is not
// (PCSCF_DISCOVERY=failed): exit 1, and the unit's restart runs discovery
// again. Nothing here depends on a configuration file existing — installing
// the package and inserting a SIM is the opt-in.
bool DiscoveryFailed() { return EnvOr("PCSCF_DISCOVERY", "") == "failed"; }
constexpr std::string_view NoPcscfIdleText = "no P-CSCF — none configured (PCSCF=), none discovered (see the ims-pdn-up lines) — and nothing to resume; set PCSCF= in /etc/imsd.env to name one";
constexpr std::string_view NoPcscfDiscoveryFailed = "no P-CSCF: discovery failed (see the ims-pdn-up lines) and nothing to resume";

// ---- sockaddr helper ------------------------------------------------------
socklen_t MakeAddr(std::string_view ip, int port, sockaddr_storage& ss) {
    std::memset(&ss, 0, sizeof ss);
    std::string s(ip);
    if (Is6(ip)) {
        auto* a = reinterpret_cast<sockaddr_in6*>(&ss);
        a->sin6_family = AF_INET6; a->sin6_port = htons(static_cast<uint16_t>(port));
        inet_pton(AF_INET6, s.c_str(), &a->sin6_addr);
        return sizeof(sockaddr_in6);
    }
    auto* a = reinterpret_cast<sockaddr_in*>(&ss);
    a->sin_family = AF_INET; a->sin_port = htons(static_cast<uint16_t>(port));
    inet_pton(AF_INET, s.c_str(), &a->sin_addr);
    return sizeof(sockaddr_in);
}

// The port a socket address names.
int PortOf(const sockaddr_storage& ss) {
    return ss.ss_family == AF_INET6 ? ntohs(reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_port) : ntohs(reinterpret_cast<const sockaddr_in*>(&ss)->sin_port);
}

// The host a socket address names, as text.
std::string HostOf(const sockaddr_storage& ss) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET6) inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(&ss)->sin6_addr, buf, sizeof buf);
    else inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in*>(&ss)->sin_addr, buf, sizeof buf);
    return buf;
}

// Whether two socket addresses name the same host and port: for IPv6 the
// scope too (a link-local address is a host of one link). One that names
// none is the same as nothing, another such one included.
bool SameEnd(const sockaddr_storage& a, const sockaddr_storage& b) {
    if (a.ss_family == AF_UNSPEC || a.ss_family != b.ss_family || PortOf(a) != PortOf(b) || HostOf(a) != HostOf(b)) return false;
    return a.ss_family != AF_INET6 ||
           reinterpret_cast<const sockaddr_in6*>(&a)->sin6_scope_id == reinterpret_cast<const sockaddr_in6*>(&b)->sin6_scope_id;
}

// A socket's own name (getsockname); all zeros where that fails.
sockaddr_storage NameOf(int fd) {
    sockaddr_storage ss{}; socklen_t l = sizeof ss;
    if (getsockname(fd, reinterpret_cast<sockaddr*>(&ss), &l) != 0) ss = {};
    return ss;
}

// ---- SIP over the protected TCP flow --------------------------------------
enum class Transport { Tcp, Udp };
constexpr std::string_view TransportName(Transport t) { return t == Transport::Udp ? "UDP" : "TCP"; }

// The protected client flow: our requests to the P-CSCF's protected server
// port and their responses. TCP is the shape every carrier that works so far
// serves; UDP is the alternative for a P-CSCF that never answers the TCP
// connect (O2 UK, 2026-09-17). Both run through the same SA pair — the xfrm
// policies select on ports only — and the same Via port.
// A P-CSCF refusing a fresh security association (KPN: Security-Server
// spi-s=0 to a fresh REGISTER on an address whose registration is still
// live). Handled in-process: a
// systemd restart every RestartSec would never clear it.
struct ThrottledError : std::runtime_error { using std::runtime_error::runtime_error; };
// A REGISTER the network refused: the protected one, or a reregistration,
// answered with a final other than 200 (a reregistration's 401 asks for a
// re-authentication imsd does not do over the old SAs: a refusal carrying
// 401); the unprotected initial one answered with a final from 300 up (its
// 401 is the challenge). The status and its Retry-After feed
// imsd::engine::RegRecovery.
struct RefusedError : std::runtime_error {
    int status;
    long retryAfter;
    RefusedError(const std::string& what, int st, long ra) : std::runtime_error(what), status(st), retryAfter(ra) {}
};
// Bytes of SIP that fit one ESP-protected IPv6 packet at the ims PDN's
// 1280-byte MTU (40 IPv6 + 8 ESP + 16 IV + 8 UDP + padding + 12 ICV).
constexpr std::size_t UdpSinglePacketBudget = 1190;

// The secret in the To tag of a 400 to a request cut short
// (imsd::msg::BuildBadRequest): drawn at the first such request, the same
// until imsd stops.
const std::string& BadRequestSecret() {
    static const std::string secret = imsd::util::Rng().Token(16);
    return secret;
}

class SipFlow {
public:
    // TCP: connect up to `tries` times (12-s timeout each, 10 s apart). An
    // attempt the network never answers counts towards `silentLimit` (0 =
    // unlimited); an attempt refused locally — connect() itself failing:
    // EADDRNOTAVAIL (the 4-tuple still in TIME_WAIT from the previous flow),
    // ENETUNREACH (no route yet) — does not, so a restart within 60 s of the
    // last one keeps retrying instead of concluding the P-CSCF is silent. UDP: bind the same client port and connect() the
    // datagram socket to the same peer — the kernel then delivers that peer's
    // datagrams here in preference to the unconnected ServerPorts socket on
    // the same port. A UDP connect() cannot be refused by the peer, so it is
    // one attempt. `tick` is called before every try and then before every
    // second of a try's wait for its answer and of the pause before the
    // next try: what the caller must do at least that often while this
    // thread waits (the wake alarm, under a registration step and under
    // the connect for a call's resend).
    bool Connect(const std::string& local, int lport, const std::string& pcscf, int pport, Transport t, int tries = 10, int silentLimit = 0,
                 const std::function<void()>& tick = {}) {
        transport_ = t;
        lastConnectLocal_ = false;
        int fam = Is6(local) ? AF_INET6 : AF_INET;
        if (tick) tick();
        if (t == Transport::Udp) {
            int fd = socket(fam, SOCK_DGRAM, 0);
            if (fd < 0) return SocketFailed();
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
            sockaddr_storage la; socklen_t ll = MakeAddr(local, lport, la);
            if (!Bind(fd, la, ll, local, lport)) return false;
            sockaddr_storage pa; socklen_t pl = MakeAddr(pcscf, pport, pa);
            if (connect(fd, reinterpret_cast<sockaddr*>(&pa), pl) != 0) {
                // a UDP connect() cannot be refused by the peer: no route
                // yet, and the like — local, like the TCP path's ENETUNREACH
                Log(std::format("UDP connect: {}", std::strerror(errno)));
                close(fd); lastConnectLocal_ = true; return false;
            }
            fd_ = fd; alive_ = true; fb_ = {}; sizeWarned_ = false;
            return true;
        }
        int silent = 0;
        for (int attempt = 0; attempt < tries; attempt++) {
            if (tick && attempt > 0) tick();
            int fd = socket(fam, SOCK_STREAM, 0);
            if (fd < 0) return SocketFailed();
            int one = 1;
            setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
            // REUSEPORT (paired with the listener's): a reconnect must bind
            // the protected client port while the ServerPorts listener holds
            // it in LISTEN state — REUSEADDR alone only covers TIME_WAIT.
            setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
            sockaddr_storage la; socklen_t ll = MakeAddr(local, lport, la);
            if (!Bind(fd, la, ll, local, lport)) return false;
            sockaddr_storage pa; socklen_t pl = MakeAddr(pcscf, pport, pa);
            // non-blocking connect + poll: Linux connect() ignores SO_SNDTIMEO,
            // so bound it ourselves (a silent P-CSCF must not hang the engine).
            fcntl(fd, F_SETFL, O_NONBLOCK);
            int rc = connect(fd, reinterpret_cast<sockaddr*>(&pa), pl);
            bool connected = (rc == 0);
            bool localRefusal = (rc < 0 && errno != EINPROGRESS);
            int err = localRefusal ? errno : 0;
            if (rc < 0 && errno == EINPROGRESS) {
                pollfd p{fd, POLLOUT, 0};
                if (PollTicked(p, 12000, tick) > 0) {
                    socklen_t el = sizeof err;
                    getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el);
                    connected = (err == 0);
                } else err = ETIMEDOUT;
            }
            if (connected) {
                fcntl(fd, F_SETFL, fcntl(fd, F_GETFL) & ~O_NONBLOCK);
                fd_ = fd; alive_ = true; fb_ = {}; sizeWarned_ = false;
                return true;
            }
            close(fd);
            lastConnectLocal_ = localRefusal;
            if (!localRefusal) silent++;
            // An answer (RST → ECONNREFUSED, ICMP → EHOSTUNREACH/ENETUNREACH)
            // counts towards the silent limit like a timeout: either way the
            // P-CSCF does not serve TCP on that port. The log says which.
            const char* why = err == ETIMEDOUT ? "no answer" : (err == EADDRNOTAVAIL ? "TIME_WAIT?" : std::strerror(err));
            if (attempt == tries - 1) {
                Log(std::format("connect failed ({}) [{}/{}]", why, attempt + 1, tries));
                return false;
            }
            if (silentLimit > 0 && silent >= silentLimit) {
                Log(std::format("connect: no answer from the P-CSCF {} times ({})", silent, why));
                return false;
            }
            Log(std::format("connect failed; retry in 10s ({}) [{}/{}]", why, attempt + 1, tries));
            for (int s = 0; s < 10; s++) {
                if (tick) tick();
                sleep(1);
            }
        }
        return false;
    }
    // poll(2) on one descriptor for `ms`, in pieces of a second with `tick`
    // called before each where there is one. Answers as poll does.
    static int PollTicked(pollfd& p, int ms, const std::function<void()>& tick) {
        if (!tick) return poll(&p, 1, ms);
        for (;;) {
            tick();
            int piece = std::min(ms, 1000);
            int r = poll(&p, 1, piece);
            if (r != 0 || (ms -= piece) <= 0) return r;
        }
    }
    // socket() failing is ours, not the network's: logged, and a local
    // refusal like a connect() the kernel turns down.
    bool SocketFailed() {
        Log(std::format("connect failed: socket: {}", std::strerror(errno)));
        lastConnectLocal_ = true;
        return false;
    }
    // A bind the kernel refuses (the address is not on the link:
    // EADDRNOTAVAIL) is logged and counts like the network's silence — it is
    // not a transient refusal to retry every 5 s. Closes fd on failure.
    bool Bind(int fd, const sockaddr_storage& la, socklen_t ll, const std::string& local, int lport) {
        if (bind(fd, reinterpret_cast<const sockaddr*>(&la), ll) == 0) return true;
        int err = errno;
        close(fd);
        lastConnectLocal_ = false;
        Log(std::format("connect failed: cannot bind {} ({})", imsd::util::HostPort(local, lport), std::strerror(err)));
        return false;
    }
    // Whether the last failed Connect() ended on a local refusal (our own
    // 4-tuple still in TIME_WAIT, no route yet) rather than on the network's
    // silence or answer — the recovery policy counts only the latter.
    bool LastConnectLocal() const { return lastConnectLocal_; }
    // MSG_NOSIGNAL: a flow the network killed (CSFB excursion, P-CSCF idle
    // drop) must surface as a send error, not a SIGPIPE.
    bool Send(std::string_view msg) {
        if (transport_ == Transport::Udp && msg.size() > UdpSinglePacketBudget && !sizeWarned_) {
            sizeWarned_ = true;
            Log(std::format("UDP: {} bytes of SIP exceed the single-packet ESP budget (~{}) at MTU 1280; the kernel sends it as IPv6 fragments — a P-CSCF that cannot reassemble ESP fragments drops it silently", msg.size(), UdpSinglePacketBudget));
        }
        std::size_t off = 0;
        while (off < msg.size()) {
            ssize_t w = send(fd_, msg.data() + off, msg.size() - off, MSG_NOSIGNAL);
            if (w <= 0) { alive_ = false; return false; }
            off += static_cast<std::size_t>(w);
        }
        return true;
    }
    void SendKeepalive() {
        if (transport_ == Transport::Udp) return;   // RFC 5626 4.4.1: CRLF keepalives are for connection-oriented transports
        if (send(fd_, "\r\n\r\n", 4, MSG_NOSIGNAL) <= 0) alive_ = false;
    }

    // The next whole message on the flow, within `timeoutSec`. With a
    // `tick` the wait for the socket is PollTicked's (Connect has what the
    // tick is for).
    std::optional<std::string> RecvMsg(double timeoutSec, const std::function<void()>& tick = {}) {
        auto deadline = std::chrono::steady_clock::now() +
            std::chrono::duration_cast<std::chrono::steady_clock::duration>(std::chrono::duration<double>(timeoutSec));
        for (;;) {
            if (auto m = fb_.TryExtract()) return m;
            auto now = std::chrono::steady_clock::now();
            if (now >= deadline) return std::nullopt;
            int ms = static_cast<int>(std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
            pollfd p{fd_, POLLIN, 0};
            int r = PollTicked(p, ms, tick);
            if (r <= 0) { if (r == 0) return std::nullopt; if (errno == EINTR) continue; return std::nullopt; }
            std::optional<std::string> m;
            if (!ReadOnce(m)) return std::nullopt;
            if (m) return m;
        }
    }
    // A message the flow already holds — whole in the frame buffer, or
    // readable on the socket now — without waiting; none when it holds
    // none whole.
    std::optional<std::string> RecvReady() {
        for (;;) {
            if (auto m = fb_.TryExtract()) return m;
            pollfd p{fd_, POLLIN, 0};
            if (poll(&p, 1, 0) <= 0) return std::nullopt;
            std::optional<std::string> m;
            if (!ReadOnce(m)) return std::nullopt;
            if (m) return m;
        }
    }
    int Fd() const { return fd_; }
    bool Alive() const { return fd_ >= 0 && alive_; }
    Transport CurrentTransport() const { return transport_; }
    // What was read and not yet dispatched goes with the flow: nothing
    // read from it can be answered once it is closed.
    void Close() { if (fd_ >= 0) { close(fd_); fd_ = -1; } alive_ = false; fb_ = {}; }
    // Close without the FIN's exchange: the kernel drops the connection at
    // once (after the peer's FIN with a reset in our FIN's place; where a
    // reset or its own giving up has ended it, it sends nothing), so the
    // same local port can connect to the same peer again in the same
    // breath. A socket closed with Close() after the peer's FIN stays in the
    // kernel's table until the peer has acknowledged ours, and a connect from
    // its port meanwhile is refused (EADDRNOTAVAIL). For a dead flow only.
    void Abort() {
        if (fd_ >= 0) { linger l{1, 0}; setsockopt(fd_, SOL_SOCKET, SO_LINGER, &l, sizeof l); }
        Close();
    }
private:
    // One read of the socket once poll(2) has named it: `m` is the message a
    // datagram held (UDP); on TCP the bytes go to the frame buffer. False
    // when the flow is dead and the caller has nothing more to read.
    bool ReadOnce(std::optional<std::string>& m) {
        char buf[65535];
        ssize_t n = recv(fd_, buf, sizeof buf, 0);
        if (transport_ == Transport::Udp) {
            // One datagram = one message (RFC 3261 18.3): never accumulated
            // across datagrams. An empty datagram is not EOF. A recv error
            // is the kernel relaying an ICMP for the inner (decrypted) UDP
            // — port unreachable → ECONNREFUSED, prohibited/policy → EACCES
            // — i.e. the peer answering "no"; an ICMP quoting the ESP
            // packet itself never reaches us (esp6_err ignores all but
            // PKT_TOOBIG), so UDP has no dead-flow signal beyond these and
            // the refresh timeouts.
            if (n < 0) {
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return true;
                Log(std::format("UDP flow: recv error: {}", std::strerror(errno)));
                alive_ = false; return false;
            }
            if (n == 0) return true;
            const std::string_view d(buf, static_cast<std::size_t>(n));
            std::string why;
            m = imsd::sip::DatagramMessage(d, &why);
            if (!m && !why.empty()) {
                // A request cut short of its Content-Length is answered 400
                // (RFC 3261 18.3; CutShortRequest says which); whatever else
                // DatagramMessage refuses is ignored.
                const auto head = imsd::sip::CutShortRequest(d);
                Log(std::format("UDP: {} — {}", why, head ? "answered 400" : "ignored"));
                if (head && !Send(imsd::msg::BuildBadRequest(*head, BadRequestSecret()))) return false;
            }
            return true;
        }
        // EOF/RST is not a timeout: mark the flow dead so the engine's
        // reconnect path notices within one loop turn instead of at the
        // next (possibly 30-min-away) keepalive refresh.
        if (n <= 0) { alive_ = false; return false; }
        fb_.Append(std::string_view(buf, static_cast<std::size_t>(n)));
        return true;
    }
    int fd_ = -1;
    bool alive_ = false;
    bool lastConnectLocal_ = false;
    Transport transport_ = Transport::Tcp;
    bool sizeWarned_ = false;
    imsd::sip::FrameBuffer fb_;
};

// ---- protected-port listeners (terminating requests: remote BYE/UPDATE) ---
struct Inbound {
    std::string msg;
    std::function<void(const std::string&)> reply;
};

class ServerPorts {
public:
    // Whether a packet from `own` to `peer` runs on a path of the SA pair:
    // the shell answers, from its record of the pair (Engine::InsideSa).
    // These ports take a request from any source (AGENTS.md §12); an
    // answer they send that runs on neither path goes without
    // P-Access-Network-Info, which names the serving cell (RFC 7315 4.4.2:
    // a UA inserts it into what "is going to be securely sent" to its
    // proxy).
    void SetInsideSa(std::function<bool(const sockaddr_storage&, const sockaddr_storage&)> f) { insideSa_ = std::move(f); }

    void Open(const std::string& local) {
        int fam = Is6(local) ? AF_INET6 : AF_INET;
        for (int port : {PortUc, PortUs}) {
            int ls = socket(fam, SOCK_STREAM, 0);
            if (ls >= 0) {
                int one = 1;
                setsockopt(ls, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                // paired with SipFlow::Connect's REUSEPORT (reconnect binds
                // the client port while this listener holds it)
                setsockopt(ls, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
                sockaddr_storage a; socklen_t l = MakeAddr(local, port, a);
                if (bind(ls, reinterpret_cast<sockaddr*>(&a), l) == 0 && listen(ls, 4) == 0) {
                    fcntl(ls, F_SETFL, O_NONBLOCK);
                    listeners_.push_back(ls);
                } else { close(ls); }
            }
            int us = socket(fam, SOCK_DGRAM, 0);
            if (us >= 0) {
                int one = 1;
                setsockopt(us, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
                sockaddr_storage a; socklen_t l = MakeAddr(local, port, a);
                if (bind(us, reinterpret_cast<sockaddr*>(&a), l) == 0) {
                    fcntl(us, F_SETFL, O_NONBLOCK);
                    udp_.push_back(us);
                    (port == PortUc ? udpUc_ : udpUs_) = us;
                } else { close(us); }
            }
            Log(std::format("listening on protected port {} (TCP+UDP)", port));
        }
    }

    std::vector<Inbound> Poll() {
        std::vector<Inbound> out;
        for (int ls : listeners_) {
            for (;;) {
                sockaddr_storage peer{}; socklen_t pl = sizeof peer;
                int c = accept(ls, reinterpret_cast<sockaddr*>(&peer), &pl);
                if (c < 0) break;
                fcntl(c, F_SETFL, O_NONBLOCK);
                conns_.push_back({c, {}, PortOf(NameOf(c)), peer});
            }
        }
        for (int us : udp_) {
            for (;;) {
                char buf[65535];
                sockaddr_storage src; socklen_t sl = sizeof src;
                ssize_t n = recvfrom(us, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&src), &sl);
                if (n < 0) break;
                std::string_view sv(buf, static_cast<std::size_t>(n));
                bool blank = sv.find_first_not_of("\r\n \t") == std::string_view::npos;
                if (blank) continue;
                // One datagram = one message, framed as on the client flow
                // (RFC 3261 18.3): bytes past its Content-Length are
                // discarded; a request whose body is shorter than its
                // Content-Length is answered 400 (CutShortRequest says
                // which), the way any answer goes from here (below);
                // whatever else DatagramMessage refuses is ignored with a
                // line. One of white space alone, or of no bytes, was
                // passed over above.
                std::string why;
                auto framed = imsd::sip::DatagramMessage(sv, &why);
                bool cutShort = false;
                if (!framed) {
                    framed = imsd::sip::CutShortRequest(sv);
                    cutShort = framed.has_value();
                }
                if (!framed) {
                    if (!why.empty()) Log(std::format("UDP: {} on server socket {} — ignored", why, us == udpUc_ ? PortUc : PortUs));
                    continue;
                }
                std::string msg = std::move(*framed);
                if (imsd::sip::Status(msg).has_value()) {
                    // A response here means the P-CSCF answered to the Via port
                    // instead of the source port of our request (rport) — it
                    // never reaches the client flow. Say so.
                    Log(std::format("UDP response on server socket {} from port {} ignored: {}", us == udpUc_ ? PortUc : PortUs, PortOf(src), std::string_view(msg).substr(0, msg.find("\r\n"))));
                    continue;
                }
                if (!imsd::sip::Status(msg).has_value()) {  // request only
                    sockaddr_storage s = src; socklen_t sll = sl;
                    int rs = us;
                    // RFC 3261 18.2.2: rport-less UDP requests get their
                    // response at the Via sent-by port, not the source
                    // port. KPN's P-CSCF sends in-dialog requests from its
                    // protected client port but silently drops responses
                    // sent back there (s57: every UPDATE/BYE 200 ignored,
                    // audit kills the call); the Via port is its protected
                    // server port, whose SA pairs with OUR client-port
                    // socket — respond from that one so the uc->ps SA
                    // carries it.
                    if (auto vp = imsd::sip::ViaResponsePort(msg)) {
                        if (s.ss_family == AF_INET6)
                            reinterpret_cast<sockaddr_in6*>(&s)->sin6_port =
                                htons(static_cast<uint16_t>(*vp));
                        else
                            reinterpret_cast<sockaddr_in*>(&s)->sin_port =
                                htons(static_cast<uint16_t>(*vp));
                        if (udpUc_ >= 0) rs = udpUc_;
                    }
                    // The closure keeps which of the two ports the answer
                    // leaves by, not the socket's descriptor: CloseAll closes
                    // that, and the kernel gives a closed descriptor's number
                    // out again.
                    auto reply = [this, uc = rs == udpUc_, s, sll](const std::string& r) mutable {
                        const int from = uc ? udpUc_ : udpUs_;
                        if (from < 0) return;
                        const std::string o = Leaving(r, NameOf(from), s);
                        sendto(from, o.data(), o.size(), 0, reinterpret_cast<sockaddr*>(&s), sll);
                    };
                    if (cutShort) {
                        Log(std::format("UDP: {} on server socket {} — answered 400", why, us == udpUc_ ? PortUc : PortUs));
                        reply(imsd::msg::BuildBadRequest(msg, BadRequestSecret()));
                        continue;
                    }
                    out.push_back({std::move(msg), std::move(reply)});
                }
            }
        }
        for (auto it = conns_.begin(); it != conns_.end();) {
            bool eof = false;
            for (;;) {
                char buf[65535];
                ssize_t n = recv(it->fd, buf, sizeof buf, 0);
                if (n == 0) { eof = true; break; }
                if (n < 0) break;
                it->fb.Append(std::string_view(buf, static_cast<std::size_t>(n)));
            }
            while (auto m = it->fb.TryExtract()) {
                if (!imsd::sip::Status(*m).has_value()) {
                    // What is sent through this closure is written to the
                    // newest connection held from this request's peer to the
                    // port the request came in on, and is not sent where none
                    // is held. The closure keeps the port and the peer, not
                    // the descriptor: Poll closes that when the peer has ended
                    // the connection, and the kernel gives a closed
                    // descriptor's number out again, to a pipe, a file or the
                    // connection of whoever connects next.
                    out.push_back({*m, [this, port = it->port, peer = it->peer](const std::string& r) {
                        const Conn* c = Find(port, peer);
                        if (!c) { Gone(port, peer); return; }
                        const std::string o = Leaving(r, NameOf(c->fd), c->peer);
                        (void)!write(c->fd, o.data(), o.size());
                    }});
                }
            }
            if (eof) { close(it->fd); it = conns_.erase(it); } else { ++it; }
        }
        return out;
    }

    void CloseAll() {
        for (int f : listeners_) close(f);
        for (int f : udp_) close(f);
        for (auto& c : conns_) close(c.fd);
        listeners_.clear(); udp_.clear(); conns_.clear();
        udpUc_ = udpUs_ = -1;
    }
private:
    // An accepted connection: the port of ours it came in on and the peer
    // accept named.
    struct Conn { int fd; imsd::sip::FrameBuffer fb; int port; sockaddr_storage peer; };

    // The connection held from `peer` to our port `port`: the newest, where
    // an older one that ended in an error stands until Poll reads its end;
    // none where none is held.
    const Conn* Find(int port, const sockaddr_storage& peer) const {
        const Conn* found = nullptr;
        for (const Conn& c : conns_)
            if (c.port == port && SameEnd(c.peer, peer)) found = &c;
        return found;
    }

    // `r` as it leaves from `own` to `peer` (SetInsideSa).
    std::string Leaving(const std::string& r, const sockaddr_storage& own, const sockaddr_storage& peer) {
        if (insideSa_ && insideSa_(own, peer)) return r;
        std::string bare = imsd::sip::WithoutHeader(r, "P-Access-Network-Info");
        if (bare.size() != r.size() && !saidOutside_) {
            saidOutside_ = true;
            Log(std::format("an answer from port {} to {} is on neither path of the SA pair on record: it goes without P-Access-Network-Info, as every such answer does (said once)", PortOf(own),
                            imsd::util::HostPort(HostOf(peer), PortOf(peer))));
        }
        return bare;
    }

    // An answer with no connection to go out on.
    void Gone(int port, const sockaddr_storage& peer) {
        if (!saidClosed_) Log(std::format("an answer from port {} to {} is not sent: no connection from that peer to that port is held (said once)", port,
                                          imsd::util::HostPort(HostOf(peer), PortOf(peer))));
        saidClosed_ = true;
    }

    std::function<bool(const sockaddr_storage&, const sockaddr_storage&)> insideSa_;
    bool saidOutside_ = false;
    bool saidClosed_ = false;
    int udpUc_ = -1, udpUs_ = -1;
    std::vector<int> listeners_, udp_;
    std::vector<Conn> conns_;
};

// ---- registration state ---------------------------------------------------
struct RegState {
    std::string callid, ftag;
    long cseq = 2;
    std::uint32_t spiUc = 0;
    std::uint32_t spiUs = 0;
    long expiry = 0;
    // The card application the challenge goes to, by its slot and AID: the
    // ISIM when the card's identity was read from it, else the USIM.
    int slot = 0;
    std::string aid;
    // The identity this registration was made under. Set on the fresh 200
    // and when a resume takes its state file's (the file's since 1.2.3; the
    // derived one for an older file, as 1.2.2 wrote it for a registration
    // under it); empty before the first of either.
    imsd::aka::Identity id;
    // Contact user-part of the stored binding (UUID since the s53 oracle
    // diff; empty = legacy IMSI binding from an older state file).
    std::string contactUser;
    // The answer to the last challenge — the 401's nonce, our cnonce and
    // the response — which every reregistration carries verbatim (TS
    // 24.229 5.1.1.4.2 a). Empty = a registration resumed from a pre-0.3.11
    // state file; its reregistrations carry an empty digest, the pre-0.3.11
    // shape, until the next fresh registration.
    std::string authNonce, authCnonce, authResponse;
    // The Security-Verify this registration's protected REGISTERs, its
    // reg-event SUBSCRIBE and its INVITEs echo: the 401's whole
    // Security-Server list (RFC 3329 §2.3.1). Set on the fresh 200 and at
    // the resume, never from an attempt in flight:
    // the member ss_ holds a fresh attempt's 401 before that attempt can
    // still abort (the throttle, an unsupported mechanism), and the
    // standing registration's state writes must not store it.
    std::string securityServer;
};

// Writable directory for the daemon's own files: the persisted registration
// context, media stats, and optional debug dumps. Root daemon (the packaged
// service): /var/lib/imsd; --session/dev runs: the XDG state dir.
std::string StateDir() {
    if (NativePdn) return "/run/imsd";
    if (geteuid() == 0) return "/var/lib/imsd";
    if (const char* x = std::getenv("XDG_STATE_HOME")) return std::format("{}/imsd", std::string(x));
    return std::format("{}/.local/state/imsd", EnvOr("HOME", "/tmp"));
}

// tiny JSON reader/writer for the persisted registration context.
std::string StatePath() {
    return EnvOr("STATE_FILE", std::format("{}/imsreg.state", StateDir()));
}

// The next TP-MR, kept across restarts (TS 23.040 9.2.3.6's intent without
// the (U)SIM's EF_SMSS): one decimal number in <state dir>/sms-tpmr.
std::string TpMrPath() { return std::format("{}/sms-tpmr", StateDir()); }
std::optional<std::uint8_t> LoadTpMr() {
    std::ifstream in(TpMrPath());
    int v = -1;
    if (!(in >> v) || v < 0 || v > 255) return std::nullopt;
    return static_cast<std::uint8_t>(v);
}
void SaveTpMr(std::uint8_t mr) {
    std::error_code ec;
    std::filesystem::create_directories(StateDir(), ec);
    const std::string tmp = TpMrPath() + ".tmp";
    { std::ofstream out(tmp, std::ios::trunc); out << static_cast<int>(mr) << '\n'; }
    std::rename(tmp.c_str(), TpMrPath().c_str());   // a torn write must not read as a number
}

// `security_server` is the registration's Security-Verify (RegState's
// securityServer: the 401's joined list); a resume takes it from here
// since 0.3.12. The file's values are quoted without escaping; a value
// with a quote, a backslash or a newline in it (none RFC 3329's token
// syntax produces) is written empty, and the resume falls back to the SA.
// `impi`, `domain` and `impu` (since 1.2.3) are the identity the
// registration was made under, which a resume keeps (TryResume); the three
// have passed imsd::aka::IsimIdentity or are MakeIdentity's, so none holds
// a character the quoting cannot carry.
void PersistState(const RegState& r, const std::string& route, const std::string& ppi, const std::string& aor, const std::string& transport, const std::string& pcscf) {
    if (NativePdn) return;  // The bearer is torn down on exit. There is no state to resume.
    std::string ss = r.securityServer.find_first_of("\"\\\n") == std::string::npos ? r.securityServer : std::string();
    std::string j = std::format(
        "{{\"callid\": \"{}\", \"ftag\": \"{}\", \"cseq\": {}, \"spi_uc\": {}, "
        "\"spi_us\": {}, \"expiry\": {}, \"route\": \"{}\", \"ppi\": \"{}\", "
        "\"aor\": \"{}\", \"contact_user\": \"{}\", \"transport\": \"{}\", "
        "\"auth_nonce\": \"{}\", \"auth_cnonce\": \"{}\", \"auth_response\": \"{}\", "
        "\"security_server\": \"{}\", \"pcscf\": \"{}\", "
        "\"impi\": \"{}\", \"domain\": \"{}\", \"impu\": \"{}\"}}",
        r.callid, r.ftag, r.cseq, r.spiUc, r.spiUs, r.expiry, route, ppi, aor,
        r.contactUser, transport, r.authNonce, r.authCnonce, r.authResponse, ss, pcscf,
        r.id.impi, r.id.domain, r.id.impu);
    std::string path = StatePath();
    std::error_code ec;
    std::filesystem::create_directories(std::filesystem::path(path).parent_path(), ec);
    if (std::FILE* f = std::fopen(path.c_str(), "w")) {
        std::fwrite(j.data(), 1, j.size(), f);
        std::fclose(f);
    }
}

// A dump of a SIP message for offline reading (the README's DUMP_SIP row
// lists the dumps): one imsd received, as its framer hands it on — bytes
// past its body gone, its folded header lines joined — or one of its own,
// dumped before the send is tried. One file per kind, overwritten by the
// next dump of its kind. The dumps carry the subscriber's IMSI/MSISDN and
// addresses, so they are opt-in (DUMP_SIP=1) and mode 0600.
void DumpRaw(std::string_view name, std::string_view msg) {
    if (NativePdn || EnvOr("DUMP_SIP", "0") != "1") return;
    std::string path = std::format("{}/{}", EnvOr("DUMP_DIR", StateDir()), name);
    int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    (void)!write(fd, msg.data(), msg.size());
    close(fd);
}

struct PersistedState {
    std::optional<std::string> callid, ftag, route, ppi, aor, contactUser, transport, authNonce, authCnonce, authResponse, securityServer, pcscf, impi, domain, impu;
    std::optional<long> cseq, spiUc, spiUs, expiry;
};
std::optional<PersistedState> LoadState() {
    std::FILE* f = std::fopen(StatePath().c_str(), "r");
    if (!f) return std::nullopt;
    std::string s;
    char buf[1024]; std::size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    std::fclose(f);
    PersistedState ps;
    ps.callid = QuotedAfter(s, "\"callid\": \"");
    ps.ftag = QuotedAfter(s, "\"ftag\": \"");
    ps.route = QuotedAfter(s, "\"route\": \"");
    ps.ppi = QuotedAfter(s, "\"ppi\": \"");
    ps.aor = QuotedAfter(s, "\"aor\": \"");
    ps.contactUser = QuotedAfter(s, "\"contact_user\": \"");
    ps.transport = QuotedAfter(s, "\"transport\": \"");   // absent in pre-0.3.5 files: TCP
    ps.authNonce = QuotedAfter(s, "\"auth_nonce\": \"");       // the three absent in pre-0.3.11 files
    ps.authCnonce = QuotedAfter(s, "\"auth_cnonce\": \"");
    ps.authResponse = QuotedAfter(s, "\"auth_response\": \"");
    ps.securityServer = QuotedAfter(s, "\"security_server\": \"");   // absent in pre-0.3.12 files
    ps.pcscf = QuotedAfter(s, "\"pcscf\": \"");   // absent in pre-1.0.0 files
    ps.impi = QuotedAfter(s, "\"impi\": \"");     // the three absent in pre-1.2.3 files
    ps.domain = QuotedAfter(s, "\"domain\": \"");
    ps.impu = QuotedAfter(s, "\"impu\": \"");
    ps.cseq = IntAfter(s, "\"cseq\": ");
    ps.spiUc = IntAfter(s, "\"spi_uc\": ");
    ps.spiUs = IntAfter(s, "\"spi_us\": ");
    ps.expiry = IntAfter(s, "\"expiry\": ");
    return ps;
}

// ---- daemon-level shared state (main thread only) -------------------------
using imsd::CallInfo;
class Engine;
using Provider = imsd::provider::Provider;
std::shared_ptr<Provider> ModemProvider;
struct StatusSnapshot {
    bool registered = false;
    std::string local, pcscf, ppi;
    std::int64_t expiry = 0;
    std::int64_t cseq = 0;
    std::string smsc;          // the service centre a submission goes to (empty: none known)
    std::string simOperator;   // the SIM's operator id: MCC then MNC, as ModemManager gives it (empty: no SIM read when the status was taken)
};

// engine -> main-loop event
struct Event {
    enum class Type { Added, State, Deleted, Registration, Status, Fatal, Idle, SmsReceived, SmsState, Work } type;
    CallInfo info;                 // Added
    std::string uni, state, reason;  // State/Deleted; SmsState (uni: the message id); SmsReceived (uni: the id)
    StatusSnapshot status;         // Registration/Status
    std::string text;              // Fatal, Idle
    imsd::engine::SmsReceived sms; // SmsReceived
    std::int64_t at = 0;           // SmsReceived: when it arrived (epoch seconds)
    std::string to;                // SmsReceived: the subscriber it arrived for (the own number the daemon held then)
    std::string simOperator;       // SmsReceived: the operator id of the SIM it arrived under
    bool on = false;               // Work: a registration step or a text's sending wants the work's lock (true: at its begin, after its wait for a hold) or no longer does (at its end, for such a wait)
};

GDBusConnection* DbusConn = nullptr;
std::map<std::string, CallInfo> Calls;   // main thread only
StatusSnapshot StatusSnap;                    // main thread only
GMainLoop* MainLoop = nullptr;
bool FatalExit = false;   // set by an engine-fatal event: main() exits non-zero so systemd restarts us

using imsd::mm::Loss;
Loss BackendLoss = Loss::None;   // main thread only

std::int64_t NowEpoch() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
}

// The recovery policy's holds, kept for the next process: the network's
// word (a Retry-After, the schedule after a refused or throttled fresh
// attempt, a terminated binding's wait) outlives a restart of imsd, and
// an upgrade restarts it. They are filed under the PDN's address —
// another one, or a reboot, starts clean — so the file names that
// address and the boot, and lives in /run. Seconds left at
// `written_at`, which is on the boot clock: no clock step moves it, and
// it runs through a suspend as the network's timers do. Whether the old
// registration is gone travels with them: a restart inside a hold must
// not resume over SAs the network has written off.
std::int64_t BootSeconds() {
    timespec ts{};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return ts.tv_sec;
}

std::string BootId() {
    std::string id;
    if (std::FILE* f = std::fopen("/proc/sys/kernel/random/boot_id", "r")) {
        char buf[64];
        id.assign(buf, std::fread(buf, 1, sizeof buf, f));
        std::fclose(f);
    }
    while (!id.empty() && std::isspace(static_cast<unsigned char>(id.back()))) id.pop_back();
    return id;
}

// The recovery policy runs on the same clock: a hold in the process and
// its copy in the file age alike, through a suspend as the network's
// timers do.
double Boot() {
    timespec ts{};
    clock_gettime(CLOCK_BOOTTIME, &ts);
    return static_cast<double>(ts.tv_sec) + static_cast<double>(ts.tv_nsec) / 1e9;
}

std::string HoldsPath() {
    if (NativePdn) return "/run/imsd/holds";
    if (const char* o = std::getenv("HOLDS_FILE")) return o;
    if (geteuid() == 0) return "/run/imsd.holds";
    return std::format("{}/imsd.holds", EnvOr("XDG_RUNTIME_DIR", "/tmp"));
}

void PersistHolds(const imsd::engine::RegRecovery::Held& h, const std::string& pdn) {
    std::string path = HoldsPath();
    if (!h.Any()) {
        // nothing to keep: the file goes — when it is ours. A device node or a
        // link the HOLDS_FILE knob points at (/dev/null switches the file off) is
        // emptied instead, never unlinked.
        std::error_code ec;
        auto st = std::filesystem::symlink_status(path, ec);
        if (std::filesystem::is_regular_file(st)) std::remove(path.c_str());
        else if (std::filesystem::exists(st)) { if (std::FILE* f = std::fopen(path.c_str(), "w")) std::fclose(f); }
        return;
    }
    std::string j = std::format("{{\"pdn\": \"{}\", \"boot\": \"{}\", \"written_at\": {}, \"hold\": {}, \"fresh_hold\": {}, \"throttle_minutes\": {}, \"old_gone\": {}, \"refusals\": {}}}\n",
                                pdn, BootId(), BootSeconds(), static_cast<long>(std::ceil(h.hold)), static_cast<long>(std::ceil(h.freshHold)), h.throttleMinutes, h.oldGone ? "true" : "false", h.refusals);
    if (std::FILE* f = std::fopen(path.c_str(), "w")) {
        std::fwrite(j.data(), 1, j.size(), f);
        std::fclose(f);
    }
}

std::optional<imsd::engine::RegRecovery::Held> LoadHolds(const std::string& pdn) {
    std::FILE* f = std::fopen(HoldsPath().c_str(), "r");
    if (!f) return std::nullopt;
    std::string s;
    char buf[512]; std::size_t n;
    while ((n = std::fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, n);
    std::fclose(f);
    if (imsd::util::CanonicalAddr(QuotedAfter(s, "\"pdn\": \"").value_or("")) != imsd::util::CanonicalAddr(pdn)) return std::nullopt;
    if (QuotedAfter(s, "\"boot\": \"").value_or("") != BootId()) return std::nullopt;
    long elapsed = BootSeconds() - IntAfter(s, "\"written_at\": ").value_or(0);
    imsd::engine::RegRecovery::Held h;
    h.hold = std::max<long>(0, IntAfter(s, "\"hold\": ").value_or(0) - elapsed);
    h.freshHold = std::max<long>(0, IntAfter(s, "\"fresh_hold\": ").value_or(0) - elapsed);
    h.throttleMinutes = static_cast<int>(IntAfter(s, "\"throttle_minutes\": ").value_or(h.throttleMinutes));
    h.oldGone = s.find("\"old_gone\": true") != std::string::npos;
    h.refusals = static_cast<int>(IntAfter(s, "\"refusals\": ").value_or(0));
    if (!h.Any()) return std::nullopt;
    return h;
}

// build an a{sv} from a CallInfo (matches imsd.py _d typing)
GVariant* CallVariant(const CallInfo& c) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "uni", g_variant_new_string(c.uni.c_str()));
    g_variant_builder_add(&b, "{sv}", "number", g_variant_new_string(c.number.c_str()));
    g_variant_builder_add(&b, "{sv}", "state", g_variant_new_string(c.state.c_str()));
    g_variant_builder_add(&b, "{sv}", "reason", g_variant_new_string(c.reason.c_str()));
    g_variant_builder_add(&b, "{sv}", "startedAt", g_variant_new_int64(c.startedAt));
    g_variant_builder_add(&b, "{sv}", "answeredAt", g_variant_new_int64(c.answeredAt));
    g_variant_builder_add(&b, "{sv}", "direction", g_variant_new_string(c.direction.c_str()));
    return g_variant_builder_end(&b);
}

void EmitSignal(const char* name, GVariant* params) {
    if (!DbusConn) return;
    g_dbus_connection_emit_signal(DbusConn, nullptr, ObjPath, Iface, name, params, nullptr);
}

// ---- Messaging subscribers (§8.4) — main thread only. The Messaging
// signals carry a text's content, so they are never broadcast: Subscribe
// runs the Messaging polkit gate and records the caller's unique bus name,
// and Received / StateChanged go unicast to each name recorded, which the
// bus delivers to that connection (root's busctl monitor sees them as
// well). A subscription ends with the
// connection (its name watch). The submission's outcome (sent / failed)
// also reaches the connection that called Send, subscribed or not; the
// later delivery states reach subscribers.
std::set<std::string> Subscribers;
std::map<std::string, guint> SubscriberWatches;
std::map<std::string, std::string> SendOrigins;   // message id -> the Send caller's unique name

void OnSubscriberVanished(GDBusConnection*, const gchar* name, gpointer) {
    if (!Subscribers.erase(name)) return;
    if (auto it = SubscriberWatches.find(name); it != SubscriberWatches.end()) { g_bus_unwatch_name(it->second); SubscriberWatches.erase(it); }
    Log(std::format("sms: {} unsubscribed (its connection is gone; {} subscriber(s))", name, Subscribers.size()));
}

void SubscribeMessaging(GDBusConnection* conn, const std::string& sender) {
    if (!Subscribers.insert(sender).second) return;
    SubscriberWatches[sender] = g_bus_watch_name_on_connection(conn, sender.c_str(), G_BUS_NAME_WATCHER_FLAGS_NONE, nullptr, OnSubscriberVanished, nullptr, nullptr);
    Log(std::format("sms: {} subscribed ({} subscriber(s))", sender, Subscribers.size()));
}

// a Messaging signal to one connection
void EmitSignalTo(const std::string& destination, const char* name, GVariant* params) {
    if (!DbusConn) return;
    g_dbus_connection_emit_signal(DbusConn, destination.c_str(), ObjPath, MessagingIface, name, params, nullptr);
}

// ---- the store of received messages (§7.9): one record file per message
// under <state dir>/sms, written by the engine thread as a message arrives
// and read, listed and deleted by the D-Bus thread (List/Delete, §8.4).
// A record is written whole to a .tmp beside it, fsynced, linked to its
// name with link(2) — which refuses a name already taken — and the .tmp
// removed, the directory fsynced after it, so a listing never sees a
// half-written one and nothing is replaced. The three scans — the start's
// sweep, List's read and the count for the journal — go through
// opendir(3), readdir(3), stat(2) and read(2), whose errors come back as
// values. What a scan cannot read is a StoreFault, logged by the scan that
// met it;
// List's read and the count hand theirs back as well.
std::string SmsStoreDir() { return std::format("{}/sms", StateDir()); }

bool ValidSmsId(std::string_view id) {
    if (id.empty() || id.size() > 64) return false;
    for (char c : id)
        if (!std::isalnum(static_cast<unsigned char>(c)) && c != '-') return false;
    return true;
}

std::string SmsRecordPath(std::string_view id) { return std::format("{}/{}.msg", SmsStoreDir(), id); }

// What kept a scan of the store from reading it whole: where it stopped
// and the system's error. Empty when nothing did.
struct StoreFault {
    std::string path;
    int err = 0;
    explicit operator bool() const { return err != 0; }
    std::string Reason() const { return std::generic_category().message(err); }
};

void LogStoreFault(const StoreFault& f) { Log(std::format("sms store: cannot read {}: {}", f.path, f.Reason())); }

// The names in the store directory. A directory that is not there holds
// none and is no fault: the first record stored makes it. Any other
// failure to open it, or to read it to its end, is — and the names read
// until then are not handed over.
StoreFault SmsStoreNames(std::vector<std::string>& names) {
    const std::string dir = SmsStoreDir();
    DIR* d = opendir(dir.c_str());
    if (!d) {
        const int err = errno;   // read before the fault copies the path: an allocation may change it
        return err == ENOENT ? StoreFault{} : StoreFault{dir, err};
    }
    StoreFault fault;
    for (;;) {
        errno = 0;   // readdir(3): a null with errno unchanged is the end
        const dirent* e = readdir(d);
        if (!e) {
            if (const int err = errno; err != 0) fault = {dir, err};
            break;
        }
        names.emplace_back(e->d_name);
    }
    closedir(d);
    if (fault) names.clear();
    return fault;
}

// A store file's name by its ending: `<something>.msg` a record,
// `<something>.tmp` a writer's temporary file.
bool HasStoreSuffix(std::string_view name, std::string_view suffix) { return name.size() > suffix.size() && name.ends_with(suffix); }

// Whether `path` is a regular file, a symbolic link to one included. One
// that is gone since the directory was read is not, and no fault; any
// other failure of stat(2) is the fault.
bool IsStoreFile(const std::string& path, StoreFault& fault) {
    struct stat st {};
    if (stat(path.c_str(), &st) != 0) {
        if (const int err = errno; err != ENOENT) fault = {path, err};
        return false;
    }
    return S_ISREG(st.st_mode);
}

// A store file's whole content into `text`. False when the file is gone
// since the directory was read (no fault) or could not be opened or read
// to its end (the fault).
bool ReadStoreFile(const std::string& path, std::string& text, StoreFault& fault) {
    const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (const int err = errno; err != ENOENT) fault = {path, err};
        return false;
    }
    bool whole = false;
    char buf[4096];
    for (;;) {
        const ssize_t n = read(fd, buf, sizeof buf);
        if (n > 0) { text.append(buf, static_cast<std::size_t>(n)); continue; }
        const int err = n < 0 ? errno : 0;
        if (err == EINTR) continue;
        if (err != 0) fault = {path, err};
        else whole = true;
        break;
    }
    close(fd);
    return whole;
}

// The .tmp files a crash left (between the open and the link, or between
// the link and the unlink, when one is a record's second name): unlinked
// at the engine's start, before it takes its first message; the count is
// of those the unlink removed. A record whose second name goes keeps its
// inode. A store that cannot be read is logged and left: the daemon
// starts all the same.
int SweepSmsStore() {
    std::vector<std::string> names;
    StoreFault fault = SmsStoreNames(names);
    int n = 0;
    for (const std::string& name : names) {
        if (!HasStoreSuffix(name, ".tmp")) continue;
        const std::string path = std::format("{}/{}", SmsStoreDir(), name);
        StoreFault here;
        if (!IsStoreFile(path, here)) {
            if (here && !fault) fault = here;
            continue;
        }
        if (unlink(path.c_str()) == 0) n++;
    }
    if (fault) LogStoreFault(fault);
    return n;
}

// Stores a received message under its id. Exists: the store already
// holds that name (a run's own ids never repeat); the caller takes the
// next id. Failed (with `why`): the directory or the
// file could not be made.
enum class StoreResult { Stored, Exists, Failed };
StoreResult StoreReceivedSms(const imsd::engine::StoredSms& r, std::string& why) {
    std::error_code ec;
    const std::filesystem::path dir = SmsStoreDir();
    std::filesystem::create_directories(dir, ec);
    if (ec) { why = std::format("{}: {}", dir.string(), ec.message()); return StoreResult::Failed; }
    std::filesystem::permissions(dir, std::filesystem::perms::owner_all, std::filesystem::perm_options::replace, ec);
    const std::string path = SmsRecordPath(r.id);
    const std::string tmp = path + ".tmp";
    const std::string text = imsd::engine::FormatStoredSms(r);
    // a stale .tmp — a crash between link(2) and unlink(2) below — may be a
    // record's second name: unlinked, never truncated (every .tmp is also
    // swept at the engine's start, SweepSmsStore); close-on-exec, so no descriptor of this
    // writer reaches a program imsd runs
    unlink(tmp.c_str());
    int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) { why = std::format("{}: {}", tmp, std::strerror(errno)); return StoreResult::Failed; }
    std::size_t done = 0;
    while (done < text.size()) {
        const ssize_t n = write(fd, text.data() + done, text.size() - done);
        if (n < 0) { why = std::format("{}: {}", tmp, std::strerror(errno)); close(fd); unlink(tmp.c_str()); return StoreResult::Failed; }
        done += static_cast<std::size_t>(n);
    }
    const int syncErr = fsync(fd) < 0 ? errno : 0;
    const int closeErr = close(fd) < 0 ? errno : 0;   // closed on every path
    if (syncErr || closeErr) { why = std::format("{}: {}", tmp, std::strerror(syncErr ? syncErr : closeErr)); unlink(tmp.c_str()); return StoreResult::Failed; }
    // link(2) publishes the name only if it is free — rename(2) would
    // replace a record already there
    if (link(tmp.c_str(), path.c_str()) < 0) {
        const int e = errno;
        unlink(tmp.c_str());
        if (e == EEXIST) return StoreResult::Exists;
        why = std::format("{} -> {}: {}", tmp, path, std::strerror(e));
        return StoreResult::Failed;
    }
    unlink(tmp.c_str());
    // the directory entry too: link(2) and unlink(2) are durable only with
    // the directory's own fsync (its result, like the open's, is not checked:
    // a failure here does not unstore the record)
    if (int dfd = open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC); dfd >= 0) { fsync(dfd); close(dfd); }
    return StoreResult::Stored;
}

// The stored messages, oldest first: the `.msg` files, one that reads and
// is no record skipped (logged when `log`) — one corrupt file does not
// close the store. The scan stops at the first thing it cannot read — the
// directory, a file's type, a file — with that as `fault`, logged: the
// records are then not the store's, and a caller must not hand them over
// as if they were.
struct StoreRead {
    std::vector<imsd::engine::StoredSms> records;
    StoreFault fault;
};
StoreRead LoadStoredSms(bool log = true) {
    StoreRead out;
    std::vector<std::string> names;
    out.fault = SmsStoreNames(names);
    for (const std::string& name : names) {
        if (out.fault) break;
        if (!HasStoreSuffix(name, ".msg")) continue;
        const std::string path = std::format("{}/{}", SmsStoreDir(), name);
        std::string text;
        if (!IsStoreFile(path, out.fault) || !ReadStoreFile(path, text, out.fault)) continue;
        auto r = imsd::engine::ParseStoredSms(text);
        if (!r) { if (log) Log(std::format("sms store: {} is no record; skipped", path)); continue; }
        out.records.push_back(std::move(*r));
    }
    if (out.fault) LogStoreFault(out.fault);
    std::sort(out.records.begin(), out.records.end(), imsd::engine::StoredSmsBefore);
    return out;
}

// The records in the store (what List would hand over), not the files;
// none when the store could not be read.
std::optional<std::size_t> StoredSmsCount() {
    const StoreRead store = LoadStoredSms(false);
    if (store.fault) return std::nullopt;
    return store.records.size();
}

// a received short message as the Messaging interface's a{sv} (§8.4)
GVariant* SmsVariant(const imsd::engine::SmsReceived& m, std::int64_t receivedAt, const std::string& to, const std::string& simOperator) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&b, "{sv}", "from", g_variant_new_string(m.from.c_str()));
    g_variant_builder_add(&b, "{sv}", "text", g_variant_new_string(m.text.c_str()));
    g_variant_builder_add(&b, "{sv}", "timestamp", g_variant_new_string(m.scts.c_str()));
    g_variant_builder_add(&b, "{sv}", "received", g_variant_new_int64(receivedAt));
    g_variant_builder_add(&b, "{sv}", "sc", g_variant_new_string(m.sc.c_str()));
    // from a header: made valid UTF-8 like a failed submission's reason
    if (!to.empty()) g_variant_builder_add(&b, "{sv}", "to", g_variant_new_take_string(g_utf8_make_valid(to.c_str(), -1)));
    if (!simOperator.empty()) g_variant_builder_add(&b, "{sv}", "operator", g_variant_new_string(simOperator.c_str()));
    g_variant_builder_add(&b, "{sv}", "class", g_variant_new_int32(m.msgClass.value_or(-1)));
    g_variant_builder_add(&b, "{sv}", "pid", g_variant_new_byte(m.pid));
    g_variant_builder_add(&b, "{sv}", "dcs", g_variant_new_byte(m.dcs));
    g_variant_builder_add(&b, "{sv}", "segments", g_variant_new_int32(m.segments));
    g_variant_builder_add(&b, "{sv}", "message-waiting", g_variant_new_boolean(m.messageWaiting ? TRUE : FALSE));
    if (m.portDst) g_variant_builder_add(&b, "{sv}", "port-dst", g_variant_new_uint32(*m.portDst));
    if (m.portSrc) g_variant_builder_add(&b, "{sv}", "port-src", g_variant_new_uint32(*m.portSrc));
    if (!m.data.empty()) g_variant_builder_add(&b, "{sv}", "data", g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, m.data.data(), m.data.size(), 1));
    g_variant_builder_add(&b, "{sv}", "pdu", g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, m.tpdu.data(), m.tpdu.size(), 1));
    return g_variant_builder_end(&b);
}

// ---- logind's inhibitor for sleep (main thread only) -----------------------
// Nothing of imsd runs while the phone is suspended: a suspend under a
// call stops this daemon and the call's media leg for as long as the
// phone sleeps. So imsd takes logind's block inhibitor for sleep while
// the calls table holds a call: from the call's addition (an incoming
// call's ringing; for a Dial after the recovery's try on a dead flow and
// the PANI refresh) to its removal. Under it logind refused a plain
// `systemctl suspend` on the dev phone; a request can tell it to ignore
// inhibitors (`systemctl suspend -i`).
// Where it was asked for during a suspend's operation logind refused this lock (systemd 262 on the
// dev phone: refused in a suspend's hooks before and after the sleep and
// to a call 0.1 to 0.3 s after the resume, given once logind had logged
// the operation's "finished"). So a lock that is wanted and not held is
// asked for again when logind sends PrepareForSleep with false; one
// wanted before the bus connection is there, when it comes.
// Where logind gives no lock at all (the session bus of --session has no
// logind) calls go on without one. The journal says so once until a
// call's lock is next given.
// A second lock is asked for, in the way the call's is, while the engine has work in flight that waits for
// the network: a step of the registration (Engine::Step) or a text being
// sent. A suspend under one would leave it where it stood until something
// wakes the phone: a text's waits count awake seconds. It is asked for where it is wanted and not
// held, released when nothing wants it any more, and the journal has no line for any of that.
struct SleepLock {
    const char* why;     // logind's "why": what the lock is held for
    bool told;           // its taking, its release and a refusal go to the journal
    bool want = false;
    int fd = -1;         // the inhibitor's file descriptor (-1: not held)
};
SleepLock CallLock{"a call", true};
SleepLock WorkLock{"IMS renewal or a text in flight", false};
std::atomic<double> ResumedAt{0};   // logind on the bus thread, consumed once by the SIP loop
int WorksInFlight = 0;           // the engine's Work events, true less false: what wants the work's lock now (a step that waits out a hold is not in it)
bool NoSleepLockTold = false;   // the journal has a refusal's line since a call's lock was last given
void HoldSleepOff(SleepLock& lock, bool want) {
    lock.want = want;
    if (want == (lock.fd >= 0)) return;
    if (!want) {
        close(lock.fd);
        lock.fd = -1;
        if (lock.told) Log("sleep is no longer held off (no call)");
        return;
    }
    if (!DbusConn) return;
    GError* err = nullptr;
    GUnixFDList* fds = nullptr;
    GVariant* r = g_dbus_connection_call_with_unix_fd_list_sync(
        DbusConn, "org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "Inhibit",
        g_variant_new("(ssss)", "sleep", "imsd", lock.why, "block"), G_VARIANT_TYPE("(h)"),
        G_DBUS_CALL_FLAGS_NONE, 2000, nullptr, &fds, nullptr, &err);
    if (r) {
        gint32 handle = -1;
        g_variant_get(r, "(h)", &handle);
        g_variant_unref(r);
        if (fds && handle >= 0) lock.fd = g_unix_fd_list_get(fds, handle, nullptr);
    }
    if (fds) g_object_unref(fds);
    if (lock.fd >= 0) {
        if (lock.told) {
            Log("sleep is held off while the call lasts (logind's inhibitor)");
            NoSleepLockTold = false;
        }
    } else if (lock.told && !NoSleepLockTold) {
        Log(std::format("no sleep inhibitor from logind ({}): asked again when it says a sleep is over", err ? err->message : "no file descriptor in its answer"));
        NoSleepLockTold = true;
    }
    g_clear_error(&err);
}
// logind's PrepareForSleep: at one with false, a lock that is wanted and
// not held is asked for.
void OnPrepareForSleep(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar*, GVariant* params, gpointer) {
    if (!g_variant_is_of_type(params, G_VARIANT_TYPE("(b)"))) return;
    gboolean entering = TRUE;
    g_variant_get(params, "(b)", &entering);
    if (entering) return;
    ResumedAt.store(Boot());
    HoldSleepOff(CallLock, CallLock.want);
    HoldSleepOff(WorkLock, WorkLock.want);
}

gboolean OnIdleEvent(gpointer data) {
    std::unique_ptr<Event> ev(static_cast<Event*>(data));
    switch (ev->type) {
        case Event::Type::Added: {
            Calls[ev->info.uni] = ev->info;
            HoldSleepOff(CallLock, true);
            EmitSignal("CallAdded", g_variant_new("(s@a{sv})", ev->info.uni.c_str(), CallVariant(ev->info)));
            if (ModemProvider) ModemProvider->Changed();
            break;
        }
        case Event::Type::State: {
            if (ModemProvider && ModemProvider->HoldResult(ev->uni, ev->state, ev->reason)) {
                if (NativePdn) std::println(std::cerr, "imsd: IMS call {}", ev->reason);
                break;
            }
            auto it = Calls.find(ev->uni);
            if (it != Calls.end()) {
                it->second.state = ev->state;
                it->second.reason = ev->reason;
                if (ev->state == "active" && it->second.answeredAt == 0) it->second.answeredAt = NowEpoch();
            }
            EmitSignal("CallStateChanged", g_variant_new("(sss)", ev->uni.c_str(), ev->state.c_str(), ev->reason.c_str()));
            if (ModemProvider) ModemProvider->Changed();
            break;
        }
        case Event::Type::Deleted:
            Calls.erase(ev->uni);
            HoldSleepOff(CallLock, !Calls.empty());
            EmitSignal("CallDeleted", g_variant_new("(s)", ev->uni.c_str()));
            if (ModemProvider) ModemProvider->Changed();
            break;
        case Event::Type::Registration:
            if (NativePdn) std::println(std::cerr, "imsd: IMS registration {}", ev->status.registered ? "active" : "inactive");
            StatusSnap = ev->status;
            EmitSignal("RegistrationChanged", g_variant_new("(b)", ev->status.registered ? TRUE : FALSE));
            if (ModemProvider) ModemProvider->Changed();
            break;
        case Event::Type::Status:
            StatusSnap = ev->status;
            if (ModemProvider) ModemProvider->Changed();
            break;
        case Event::Type::Fatal:
            if (NativePdn) std::println(std::cerr, "imsd: IMS engine stopped with an error");
            Log(std::format("engine fatal: {} — exiting for systemd restart", ev->text));
            FatalExit = true;   // non-zero exit, for QMI retry
            g_main_loop_quit(MainLoop);
            break;
        case Event::Type::Idle:
            // nothing to do (§7.3): a clean exit, which systemd
            // leaves alone
            Log(std::format("idle: {} — nothing to do; systemctl start imsd when that changes", ev->text));
            g_main_loop_quit(MainLoop);
            break;
        case Event::Type::Work:
            WorksInFlight = std::max(0, WorksInFlight + (ev->on ? 1 : -1));
            HoldSleepOff(WorkLock, WorksInFlight > 0);
            break;
        case Event::Type::SmsReceived:
            for (const std::string& to : Subscribers)
                EmitSignalTo(to, "Received", g_variant_new("(s@a{sv})", ev->uni.c_str(), SmsVariant(ev->sms, ev->at, ev->to, ev->simOperator)));
            break;
        case Event::Type::SmsState: {
            std::set<std::string> to = Subscribers;
            if (auto it = SendOrigins.find(ev->uni); it != SendOrigins.end()) {
                to.insert(it->second);
                if (ev->state == imsd::engine::SmsStateSent || ev->state == imsd::engine::SmsStateFailed) SendOrigins.erase(it);
            }
            // a failed submission's reason can hold the network's text (a
            // refused final's, RefusalSummary); a D-Bus string must be valid
            // UTF-8, so bytes that are not become U+FFFD here, and the C
            // string read ends at a NUL byte — the id and the state are
            // imsd's own ASCII
            gchar* reason = g_utf8_make_valid(ev->reason.c_str(), -1);
            for (const std::string& t : to)
                EmitSignalTo(t, "StateChanged", g_variant_new("(sss)", ev->uni.c_str(), ev->state.c_str(), reason));
            g_free(reason);
            break;
        }
    }
    return G_SOURCE_REMOVE;
}

void PostEvent(std::unique_ptr<Event> ev) {
    g_idle_add(OnIdleEvent, ev.release());
}

void PostWork(bool on) {
    auto ev = std::make_unique<Event>();
    ev->type = Event::Type::Work; ev->on = on;
    PostEvent(std::move(ev));
}

// ================= engine ==================================================
class Engine : public imsd::provider::VoiceControl {
public:
    Engine(imsd::Backend& backend, bool provideVoice) : provideVoice_(provideVoice), backend_(backend) {
        if (!retainsBearer_)
            std::println(std::cerr, "imsd: no registration wake alarm (suspend releases the IMS bearer)");
        else if (managed_)
            std::println(std::cerr, "imsd: keeping IMS renewal deadlines across suspend");
        // The P-CSCF a fresh registration goes to: PCSCF= when set, else the
        // first address the bring-up read from the PDN's PCO
        // (PCSCF_DISCOVERED=); no baked-in default — carrier infrastructure.
        // A resume follows the kernel's SAs instead (TryResume), whatever
        // this says today.
        if (auto* bearer = backend_.Managed()) {
            pcscfCandidates_ = bearer->Servers();
            pcscf_ = pcscfTarget_ = pcscfCandidates_.front();
        } else {
            std::vector<std::string> rejected;
            pcscfTarget_ = FreshPcscfFromEnv(&pcscfCandidates_, &rejected);
            pcscf_ = pcscfTarget_;
            std::string configured = imsd::util::CanonicalAddr(EnvOr("PCSCF", ""));
            std::string list;
            for (const std::string& c : pcscfCandidates_) list += (list.empty() ? "" : ", ") + c;
            if (!configured.empty())
                Log(pcscfCandidates_.empty() ? std::format("pcscf: configured {}", configured)
                                             : std::format("pcscf: configured {}; discovery gave {} (ignored: PCSCF= wins)", configured, list));
            else if (!pcscfCandidates_.empty())
                Log(std::format("pcscf: discovered {} (using {})", list, pcscfTarget_));
            for (const std::string& r : rejected) Log(std::format("pcscf: PCSCF_DISCOVERED entry '{}' is not an IPv6 address; ignored", r));
        }
        pcscfPort_ = std::atoi(EnvOr("PCSCF_PORT", "5060").c_str());
        dev_ = backend_.Interface();
        outDir_ = EnvOr("OUT_DIR", StateDir());
        rtpPort_ = backend_.MediaPort();
        precond_ = EnvOr("PRECOND", "0") == "1";
        // EALG: the ESP ciphers Security-Client offers, in the order
        // written (imsd::ipsec::ParseEalgOffer: with no cipher named, the
        // default list). A name imsd cannot install is passed over with a
        // line.
        {
            imsd::ipsec::EalgSetting ealg = imsd::ipsec::ParseEalgOffer(EnvOr("EALG", NativePdn ? "aes-cbc" : ""));
            for (const std::string& u : ealg.unknown) Log(std::format("EALG entry '{}' is not a cipher imsd can install; ignored", u));
            ealgOffer_ = std::move(ealg.ciphers);
        }
        // SIP_TRANSPORT: the protected leg's transport. auto (default) = TCP,
        // and when the P-CSCF never answers the TCP connect, a fresh
        // registration over UDP; tcp / udp force one. The challenge (first
        // REGISTER) is UDP regardless.
        sipPolicy_ = EnvOr("SIP_TRANSPORT", "auto");
        if (sipPolicy_ != "auto" && sipPolicy_ != "tcp" && sipPolicy_ != "udp") {
            Log(std::format("SIP_TRANSPORT={} unknown; using auto", sipPolicy_));
            sipPolicy_ = "auto";
        }
        transport_ = sipPolicy_ == "udp" ? Transport::Udp : Transport::Tcp;
        // CRLF_KEEPALIVE=<seconds>: an RFC 5626 4.4.1 ping that often on the
        // idle TCP flow, for a P-CSCF that drops a flow it hears nothing on.
        // None by default (until 1.2.3: one every 30 s): no registration of
        // imsd's negotiates them, and a ping can wake a suspended phone
        // afterwards (AGENTS.md §13). An empty value is as none; any other
        // that is no whole number of seconds is reported and sends none.
        if (std::string v = EnvOr("CRLF_KEEPALIVE", ""); !v.empty()) {
            if (auto s = imsd::util::WholeSeconds(v)) crlfKeepalive_ = *s;
            else Log(std::format("CRLF_KEEPALIVE={} is not a whole number of seconds; no CRLF keepalive", v));
        }
        mediaBin_ = ResolveMediaBin();
        // CODECS: restrict + reorder the codecs we offer and accept (bench
        // knob — a gateway that transcodes every caller up to AMR-WB never
        // lets the narrowband path run otherwise). Empty = defaults.
        codecs_ = imsd::sdp::ParseCodecList(EnvOr("CODECS", ""));
        if (!codecs_.empty()) {
            std::string list;
            for (const auto& c : codecs_) list += (list.empty() ? "" : ",") + c;
            Log(std::format("CODECS override active: {}", list));
        }
        // SMS_OVER_IMS=1: advertise +g.3gpp.smsip and take short messages
        // over IMS (§7.9) — off by default: with the tag the network may
        // deliver terminating SMS over IMS rather than the modem's NAS path
        // (operator policy, TS 24.341 5.3.3.4.2 NOTE 2). SMSC= names
        // the service centre instead of EF_SMSP.
        smsOverIp_ = !managed_ && EnvOr("SMS_OVER_IMS", "0") == "1";
        smscOverride_ = EnvOr("SMSC", "");
        if (!smsOverIp_) Log("SMS over IP: off (SMS_OVER_IMS=1 enables it)");
        // TS 23.040 9.2.3.6 has TP-MR continue from the (U)SIM's
        // Last-Used-TP-MR; imsd continues from its own last one instead
        // (<state dir>/sms-tpmr, written when a message's segments take
        // theirs, the write neither checked nor synced) and starts at random only without
        // one, to keep a status report for a message sent before a restart
        // from meeting its TP-MR on a newer one. RP-MR and the concatenation
        // reference start at random.
        tpMr_ = LoadTpMr().value_or(static_cast<std::uint8_t>(rng_.UInt(0, 255)));
        rpMr_ = static_cast<std::uint8_t>(rng_.UInt(0, 255));
        concatRef_ = static_cast<std::uint8_t>(rng_.UInt(0, 255));
        // EMERGENCY_NUMBERS: comma-separated additions to the builtin
        // 112/911 (a lab core's advertised short code, carrier extras).
        std::string extra = EnvOr("EMERGENCY_NUMBERS", "");
        for (std::size_t pos = 0; pos <= extra.size();) {
            std::size_t comma = extra.find(',', pos);
            std::size_t end = comma == std::string::npos ? extra.size() : comma;
            std::string n = extra.substr(pos, end - pos);
            std::erase(n, ' ');
            if (!n.empty()) emergencyExtra_.push_back(std::move(n));
            if (comma == std::string::npos) break;
            pos = comma + 1;
        }
    }

    void SetLocal(std::string l) { local_ = imsd::util::CanonicalAddr(l); pdnLocal_ = local_; }
    void SetDevMode(bool d) { devMode_ = d; }
    const std::string& Local() const { return local_; }

    // Dial() runs on the D-Bus thread: allocate the uni, queue the work.
    std::string Dial(const std::string& number) {
        std::scoped_lock g(cmdLock_);
        std::string uni = std::format("ims-call-{}", ++callSeq_);
        cmds_.push_back({Cmd::Kind::Dial, uni, number});
        return uni;
    }
    bool Emergency(std::string_view number) const override { return imsd::msg::IsEmergency(number, emergencyExtra_); }
    // Called after the engine thread joins. Never discard an existing
    // refusal schedule or Retry-After by acquiring a different address.
    bool MayRecover(bool waitReady, bool stopping) const {
        return imsd::mm::MayRecover(waitReady, registered_, recovery_.Holds(Boot()).Any(), stopping);
    }

    bool VoiceAvailable() const override { return !quit_.load() && Boot() < voiceUntil_.load(); }
    std::string DialRegistered(const std::string& number) override {
        std::scoped_lock g(cmdLock_);
        std::string uni = std::format("ims-call-{}", ++callSeq_);
        cmds_.push_back({Cmd::Kind::DialRegistered, uni, number, {}, false, voiceUntil_.load()});
        return uni;
    }
    void HangUp(const std::string& uni) override {
        std::scoped_lock g(cmdLock_);
        cmds_.push_back({Cmd::Kind::HangUp, uni, {}});
    }
    void Accept(const std::string& uni) override {
        std::scoped_lock g(cmdLock_);
        cmds_.push_back({Cmd::Kind::Accept, uni, {}});
    }
    void SetHeld(const std::string& uni, bool held) override {
        std::scoped_lock g(cmdLock_);
        cmds_.push_back({held ? Cmd::Kind::Hold : Cmd::Kind::Resume, uni, {}});
    }
    void SendDtmf(const std::string& uni, const std::string& tones) override {
        std::scoped_lock g(cmdLock_);
        cmds_.push_back({Cmd::Kind::Dtmf, uni, tones});
    }
    bool SmsEnabled() const { return smsOverIp_; }
    // Send() runs on the D-Bus thread: allocate the id, queue the work.
    std::string SendSms(const std::string& number, const std::string& text, bool statusReport) {
        std::scoped_lock g(cmdLock_);
        std::string id = imsd::engine::SentSmsId(smsRun_, smsStart_, ++smsSeq_);
        cmds_.push_back({Cmd::Kind::SendSms, id, number, text, statusReport});
        return id;
    }
    void Stop() {
        { std::scoped_lock g(cmdLock_); cmds_.push_back({Cmd::Kind::Stop, {}, {}}); }
        StopWakes();
    }

    // Called after the engine thread has joined. Release the media and
    // signalling routes before giving the PDN back to ModemManager.
    bool ReleasePdn() {
        if (!managed_) return true;
        StopMedia();
        bool clean = backend_.CloseMedia();
        if (ownsSa_ && !RemoveDeadPair(pdnLocal_)) clean = false;
        if (!clean) std::println(std::cerr, "imsd: IMS media or IPsec cleanup incomplete");
        return clean;
    }

    void Run() {
        if (const int n = SweepSmsStore(); n > 0) Log(std::format("sms store: {} stale temporary file(s) removed", n));
        if (auto h = LoadHolds(pdnLocal_)) {
            recovery_.Restore(Boot(), *h);
            auto kept = recovery_.Holds(Boot());   // what the policy took over: the file's values after the clamp
            if (kept.hold > 0 || kept.freshHold > 0)
                Log(std::format("a hold the network set before this start stands ({:.0f} s for any attempt, {:.0f} s for a fresh registration; the refusal schedule at {} min)", kept.hold, kept.freshHold, kept.throttleMinutes));
            else if (kept.throttleMinutes > imsd::engine::RegRecovery::ThrottleMinutesMin)
                Log(std::format("the refusal schedule stands at {} min from before this start: a refused or throttled fresh registration waits that long", kept.throttleMinutes));
            if (kept.oldGone) Log("the old registration was gone before this start: no resume over its SAs, the fresh registration once its wait has run");
        }
        for (;;) {
        try {
            Step step(*this);
            BringUp();
            break;
        } catch (const Stopping&) {
            return;
        } catch (const ThrottledError& e) {
            DeferBringUp(e.what(), imsd::engine::RegRecovery::Failure::Throttled, 0);
            if (quit_.load()) return;
            continue;
        } catch (const RefusedError& e) {
            // A refused initial registration (403, 5xx) waits like a
            // throttle: a fatal would restart imsd every RestartSec with an
            // initial REGISTER each time.
            DeferBringUp(e.what(), imsd::engine::RegRecovery::Failure::Refused, e.retryAfter);
            if (quit_.load()) return;
            continue;
        } catch (const std::exception& e) {
            if (devMode_) {
                // dev/session mode (no modem): keep the ABI up, unregistered,
                // so the D-Bus surface can be exercised without a phone.
                Log(std::format("bring-up skipped (dev mode): {}", e.what()));
                registered_ = false;
                EmitStatus(true);
                DevLoop();
                return;
            }
            Log(std::format("bring-up FAILED: {}", e.what()));
            auto ev = std::make_unique<Event>();
            ev->type = Event::Type::Fatal; ev->text = e.what();
            PostEvent(std::move(ev));
            return;
        }
        }
        server_.SetInsideSa([this](const sockaddr_storage& own, const sockaddr_storage& peer) { return InsideSa(own, peer); });
        try { server_.Open(local_); }
        catch (...) { Log("server ports unavailable; remote hangup/incoming not seen"); }
        OnRegistered();

        while (!quit_.load()) {
            CheckVoiceFlow();
            if (auto cmd = PopCmd()) { HandleCmd(*cmd); continue; }
            for (Inbound& in : server_.Poll()) {
                reply_ = in.reply;
                DispatchRequest(in.msg);
            }
            // the SMS deadline (the final's wait, the report's) is judged after
            // the server ports were drained above — a submit report that landed
            // during a blocking re-REGISTER below must not count as a timeout —
            // and after what the client flow already holds is read here, without
            // waiting: a final that came in time and was not yet read must not
            // count as one either
            if (SmsWaitOver()) {
                while (SmsWaitOver()) {
                    auto pending = sip_.RecvReady();
                    if (!pending) break;
                    OnFlowMessage(*pending);
                }
                if (SmsWaitOver()) {
                    ExecuteSms(smsOut_->OnDeadline(Mono()));
                    AfterSms();
                }
            }
            // a concatenated set that got no segment for §7.9's 30 min ages out
            // on the loop's clock, whether or not another MESSAGE ever comes
            for (const auto& d : reassembler_.Purge(Mono(), SmsReassemblyMaxAge))
                Log(std::format("sms: a concatenated text from {} (set {}, {} of {} segments held) dropped after {} min: the rest never came", d.from, d.ref, d.held, d.total, static_cast<int>(SmsReassemblyMaxAge / 60)));
            const double resumed = managed_ && retainsBearer_ ? ResumedAt.exchange(0) : 0;
            MaybeRefresh(resumed);
            MaybeReconnect();
            MaybeResubscribe(resumed);
            MaybeResendInvite();
            if (crlfKeepalive_ > 0 && !call_ && sip_.Alive() && Mono() - lastKa_ > crlfKeepalive_) { sip_.SendKeepalive(); lastKa_ = Mono(); }
            ReapMedia();
            if (call_ && Mono() > deadline_ && (call_->HoldPending() ||
                (call_->State() != imsd::engine::CallState::Active && call_->State() != imsd::engine::CallState::Held))) {
                Execute(call_->OnDeadline());
                MaybeDropCall();
            }
            ArmWake(WakeDue());
            if (auto msg = sip_.RecvMsg(0.3)) OnFlowMessage(*msg);
        }
        // shutdown: release an active call, keep the SA/registration for resume
        if (call_) { Execute(call_->OnHangup()); MaybeDropCall(); }
        sip_.Close();
        Log("engine stopped (SA left up for resume)");
    }

private:
    struct Cmd {
        enum class Kind { Dial, DialRegistered, HangUp, Accept, Hold, Resume, Dtmf, SendSms, Stop } kind;
        std::string uni, arg;        // arg: the number to dial, the tones, or a short message's destination
        std::string text;            // SendSms: the text
        bool statusReport = false;   // SendSms: ask the SC for a status report
        double voiceUntil = 0;       // DialRegistered: grant seen by the bus thread
    };
    struct Stopping {};   // the engine was told to stop while a bring-up waited

    // Whether the wait of the message in flight — its MESSAGE's final, its
    // submit report — has run out by the clock.
    bool SmsWaitOver() const { return smsOut_ && smsOut_->Deadline() > 0 && Mono() > smsOut_->Deadline(); }

    // A message read from the client flow outside a REGISTER wait: a request
    // is dispatched and answered on the flow; a response goes to the call
    // whose INVITE it answers, else to the short message or the delivery
    // report whose MESSAGE it answers, else to the reg-event subscription.
    void OnFlowMessage(const std::string& msg) {
        auto st = imsd::sip::Status(msg);
        if (!st) { reply_ = [this](const std::string& r) { sip_.Send(r); }; DispatchRequest(msg); return; }
        std::string cseq(imsd::sip::Header(msg, "CSeq").value_or(""));
        std::string callid(imsd::sip::Header(msg, "Call-ID").value_or(""));
        if (call_ && callid == call_->CallId() && cseq.ends_with("INVITE")) {
            if (rtpPolicy_ && *st >= 100 && *st <= 699 && call_->MatchesInviteResponse(msg))
                std::println(std::cerr, "imsd: INVITE response {}", *st);
            Execute(call_->OnInviteResponse(msg));
            MaybeDropCall();
        } else if (!OnSmsResponse(msg, *st)) {
            OnSubscribeResponse(msg, *st);
        }
    }

    // A bring-up the network deferred (a fresh-SA throttle) or refused: wait
    // it out here, in process, on the recovery policy's schedule, then try
    // the bring-up again. There is nothing to reconnect over meanwhile (the
    // resume just found the stored SAs unusable, or there are none) and no
    // recovery step runs from inside the wait — portPs_ says so to
    // MaybeReconnect, whatever the attempt left in it — so a Dial
    // meanwhile collapses at once, as in dev mode.
    void DeferBringUp(std::string_view why, imsd::engine::RegRecovery::Failure f, long retryAfter) {
        FreshAttemptFailed(f, retryAfter, std::format("bring-up deferred: {}", why));
        portPs_ = 0;
        registered_ = false;
        EmitStatus(true);
        WaitForPolicy();
    }

    // Wait until the policy's next step is due. A Dial/Accept/HangUp
    // arriving meanwhile must not wait in the queue and run stale once
    // registration succeeds; with no flow the call collapses to terminated
    // at once (DevLoop's rule). A wait can be long (an hour on the
    // schedule), so the REGISTER after one names the access network read
    // after it, not before. False when the engine is stopping.
    bool WaitForPolicy() {
        bool waited = false;
        // No lock under this wait, which can be an hour: nothing is waited
        // for from the network, and the alarm ends a sleep at its end. For a
        // step it is called from (the bring-up's) the lock is asked for again after.
        const int paused = !quit_.load() && recovery_.Next(Boot()).at > Boot() ? steps_ : 0;
        for (int i = 0; i < paused; i++) PostWork(false);
        while (!quit_.load() && recovery_.Next(Boot()).at > Boot()) {
            waited = true;
            if (auto cmd = PopCmd()) { HandleCmd(*cmd); MaybeDropCall(); continue; }
            ArmWake(recovery_.Next(Boot()).at);   // a wait the phone sleeps under ends with the phone awake
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        for (int i = 0; i < paused; i++) PostWork(true);
        if (waited) netAlarm_();   // the wait's alarm has fired where the phone slept under it
        if (waited && !quit_.load()) RefreshPani();
        return !quit_.load();
    }

    void KeepHolds() { PersistHolds(recovery_.Holds(Boot()), pdnLocal_); }
    // what follows a resume that failed: with a fresh target the fresh
    // registration, without one the restart's new resume attempt
    std::string ResumeFailedNext() const { return pcscfTarget_.empty() ? "the restart tries the resume again" : "the next registration is a fresh one"; }
    // a pair nothing can resume (no state file, the file another attempt's or its identity failing the check): with a fresh target the fresh registration replaces it; with none BringUp writes it off and takes it out of the kernel
    std::string ResumeDeadNext() const { return pcscfTarget_.empty() ? "nothing can resume it: the pair is removed" : "resume falls back to fresh"; }
    // the failed resume's line tail by the engine's verdict: a registration it
    // wrote off is removed (no fresh target) or replaced by the fresh one; with
    // no fresh target a resume it gives up (a 401, a refusal with a Retry-After,
    // the second refusal) is removed too; else what ResumeFailedNext says
    std::string ResumeFailedTail(const std::string& next) {
        if (!recovery_.Reconnectable()) return pcscfTarget_.empty() ? "written off by the network: the pair is removed" : "written off by the network: the next registration is a fresh one";
        if (pcscfTarget_.empty() && recovery_.Fresh()) return "the resume is given up (the engine's rule): the pair is removed";
        return next;
    }

    // dev/session mode without a modem: process commands so the ABI answers,
    // but there is no SIP socket — a Dial collapses to terminated/error.
    void DevLoop() {
        while (!quit_.load()) {
            if (auto cmd = PopCmd()) { HandleCmd(*cmd); MaybeDropCall(); continue; }
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
        }
    }

    // config
    std::string pcscf_, dev_, outDir_, local_, mediaBin_;
    long crlfKeepalive_ = 0;               // CRLF_KEEPALIVE=: seconds between pings on the idle TCP flow; 0: none
    std::vector<std::string> ealgOffer_;   // the ESP ciphers offered, in order
    // The P-CSCF a fresh registration goes to (PCSCF=, else the first of
    // PCSCF_DISCOVERED=) and the whole discovered list. pcscf_ is the one in
    // use: the same, or the kernel's SA peer while a resumed registration
    // made to another one lives (TryResume) — the next fresh registration
    // moves to the target, and back when it fails before the SA setup
    // (FreshRecover), as local_ does against pdnLocal_.
    std::string pcscfTarget_;
    std::vector<std::string> pcscfCandidates_;
    static constexpr std::string_view NoFreshPcscf = "no P-CSCF for a fresh registration: none configured (PCSCF=) and none discovered (PCSCF_DISCOVERED empty — see the ims-pdn-up lines)";
    // The PDN's own address (LOCAL, else DetectLocal) — every fresh
    // registration's. local_ differs from it only while a resume runs on the
    // address an older registration was made on (TryResume).
    std::string pdnLocal_;
    std::string sipPolicy_;              // SIP_TRANSPORT: auto | tcp | udp
    Transport transport_ = Transport::Tcp;   // the protected leg's transport in effect
    void SetTransport(Transport t) { transport_ = t; ctx_.transport = std::string(TransportName(t)); }
    std::vector<std::string> emergencyExtra_;
    int pcscfPort_ = 5060;
    int rtpPort_ = 50004;
    bool precond_ = false;
    std::vector<std::string> codecs_;   // CODECS override; empty = defaults

    // registration
    imsd::msg::Context ctx_;
    RegState reg_;
    // The identity the card gives — its ISIM's, else the one derived from
    // the IMSI — and the derived one. A fresh registration is made under the
    // first. A resumed one keeps the identity it was made under (reg_.id)
    // until the next fresh registration, as it keeps its P-CSCF and its
    // address: the binding to refresh is the one made under those names.
    imsd::aka::Identity cardId_;
    imsd::aka::Identity derivedId_;
    // The card's USIM: the challenge goes to it when the identity is not an
    // ISIM's, and after an ISIM that gave the identity and gives no result
    // for the challenge.
    std::string usimAid_;
    // The ISIM application that has given no identity since the bring-up:
    // asked again at each recovery by a fresh registration later in the
    // same run (FreshRecover), which else would go out under the derived
    // names.
    std::optional<imsd::aka::IsimApp> isimOwed_;
    std::string route_, ppi_, ss_;
    std::string simOperator_;   // the SIM's operator id as read at bring-up: MCC then MNC
    bool registered_ = false;
    // The provider exposes a usable client flow. The frozen registration
    // flag may stay set across a reconnect or a sleep past the grant.
    const bool provideVoice_;
    double grantUntil_ = 0;
    std::atomic<double> voiceUntil_{0};
    SipFlow sip_;
    ServerPorts server_;
    std::string subCallid_;   // live reg-event subscription dialog (empty: none)
    bool subPending_ = false;      // SUBSCRIBE sent, no final yet
    double subSentAt_ = 0;
    double subRetryAt_ = 0;        // a failed/ended subscription is renewed at this time (0: none due)
    double subGrantedAt_ = 0;
    double subRenewAt_ = 0;        // the live subscription is subscribed anew at this time on the boot clock, ahead of its granted expiry (0: none)
    double subRetryDelay_ = 60;    // 60 s doubling to 10 min between failed SUBSCRIBEs
    int portPs_ = 0;          // P-CSCF protected server port (reconnect target)
    imsd::ipsec::SaPaths saPaths_;   // the SA pair this run set up without an error or resumed, until it takes that pair out of the kernel: what InsideSa judges by
    imsd::engine::RegRecovery recovery_;   // what to do when the registration stops working
    bool ownsSa_ = false;
    bool saReplaced_ = false;      // the running fresh attempt got past the SA setup (the old registration's SAs are gone)

    // call
    imsd::util::Rng rng_;
    std::optional<imsd::engine::CallMachine> call_;
    bool dropCall_ = false;
    bool closeFlowWhenIdle_ = false;   // a binding was terminated under a call: its flow closes with the call
    imsd::Backend& backend_;
    const bool managed_ = backend_.Managed() != nullptr;
    const bool rtpPolicy_ = backend_.MediaPolicy();
    pid_t mediaPid_ = -1;
    int mediaCtl_ = -1;       // our end of the leg's control pipe (its stdin)
    double deadline_ = 0;
    // reply_ answers the inbound request being dispatched right now;
    // callReply_ is the call's durable response channel — refreshed from
    // reply_ on every in-dialog request, so an Accept()'s 200 OK (which
    // happens outside any inbound dispatch) still reaches the caller.
    std::function<void(const std::string&)> reply_;
    std::function<void(const std::string&)> callReply_;

    // timers
    double lastRefresh_ = 0;       // on the boot clock (Boot): the registration's lifetime runs at the network while the phone sleeps
    double lastKa_ = 0;            // on the steady clock (Mono)
    const bool retainsBearer_ = backend_.RetainsBearerOnSuspend();
    std::mutex wakeLock_;
    imsd::Fd wakeTimer_{-1};         // CLOCK_BOOTTIME_ALARM (-2: the kernel gave none)
    double wakeAt_ = 0;            // the boot-clock time it was last armed for, fired or not (0: not armed)
    std::atomic<bool> quit_{false};
    bool devMode_ = false;

    // SMS over IP (§7.9)
    bool smsOverIp_ = false;
    std::string smscOverride_;                        // SMSC=
    std::string smsc_;                                // the service centre's number (empty: none known)
    std::vector<std::uint8_t> scAddress_;             // the same as the RP-DATA's destination: [octets][toa][digits]
    std::optional<std::uint8_t> smsValidity_;         // EF_SMSP's TP-Validity-Period
    imsd::engine::RecentSubmissions smsSubmitted_;    // the Call-IDs of the MESSAGEs our submissions went out in, an hour each: a late submit report is answered 200, not 488
    std::optional<imsd::engine::SmsOutbound> smsOut_; // the message in flight
    std::deque<std::pair<std::string, imsd::engine::SmsOutbound::Params>> smsPending_;   // queued behind it
    std::set<std::string> reportCallIds_;             // the delivery reports' Call-IDs, each until a final comes for it
    imsd::engine::StatusReportBook reports_;        // the messages that asked for a status report, by TP-MR: a word for the whole message
    imsd::engine::SmsWordOrder smsOrder_;           // the submission's word before a report's (§8.4)
    imsd::sms::Reassembler reassembler_;
    imsd::engine::RecentTransactions recentMessages_;   // the retransmission table of inbound MESSAGEs outside a call's dialog (TimerJ)
    std::uint8_t tpMr_ = 0;                           // the next TP-MR, RP-MR and concatenation reference
    std::uint8_t rpMr_ = 0;
    std::uint8_t concatRef_ = 0;
    const std::string smsRun_ = imsd::engine::RunToken(std::random_device{}());   // every id's first field after its prefix: this run's token — another run gives an id out again only with the same token, second and counter
    const std::int64_t smsStart_ = NowEpoch();        // the sent ids' second
    std::atomic<std::uint64_t> smsSeq_{0};            // Send (D-Bus thread) mints ids
    std::uint64_t smsInSeq_ = 0;                      // received messages' ids (engine thread)

    // command queue
    std::mutex cmdLock_;
    std::deque<Cmd> cmds_;
    // atomic: Dial (D-Bus thread) and an inbound INVITE (engine thread) both mint unis
    std::atomic<std::uint64_t> callSeq_{0};

    static double Mono() {
        return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    // The refresh's interval: half the granted lifetime (of 3600 s where none
    // was granted), within 120-1800 s (REFRESH_INTERVAL= sets it).
    double RefreshInterval() const {
        long exp = reg_.expiry ? reg_.expiry : 3600;
        double interval = std::clamp(exp * 0.5, 120.0, 1800.0);
        if (const char* o = std::getenv("REFRESH_INTERVAL")) {
            double value = std::atof(o);
            if (value > 0 && std::isfinite(value)) interval = value;
        }
        return imsd::engine::RefreshDelay(interval, reg_.expiry, managed_ && retainsBearer_);
    }

    // Drop the session's alarm as soon as the bus or engine reports loss.
    // A SIP exchange may still be unwinding and trying to arm its guard.
    void StopWakes() {
        quit_.store(true);
        std::scoped_lock lock(wakeLock_);
        if (wakeTimer_.fd >= 0) close(std::exchange(wakeTimer_.fd, -1));
        wakeAt_ = 0;
    }

    // The wake alarm. The registration's lifetime runs at the network while
    // the phone sleeps, and the steady clock does not: a refresh counted in
    // awake seconds comes too late for a phone that sleeps most of the time
    // (the dev phone, 2026-11-19: asleep for most of a registration's two hours, no refresh, the
    // binding expired). So the refresh is due on the boot clock, and a timer
    // on CLOCK_BOOTTIME_ALARM, armed by the loop for the time WakeDue names (ArmWake's other callers arm their own), makes the
    // kernel wake a sleeping phone then (its RTC's alarm; CAP_WAKE_ALARM,
    // which the system service has). The descriptor is never read: the
    // waking is the whole of it, and the loop's own clock checks act once
    // the phone is awake. Where the kernel gives no such timer the journal
    // says so once and the daemon runs without: awake, nothing differs.
    void ArmWake(double at) {
        std::scoped_lock lock(wakeLock_);
        if (quit_.load()) return;
        // The modem can disappear after userspace freezes. Cover the loop,
        // bring-up waits and network retries here. Pass zero through to
        // disarm the previous call or SMS guard when the session goes idle.
        double addressDue = retainsBearer_ ? backend_.AddressRenewal() : 0;
        if (addressDue > 0) addressDue = std::max(addressDue, Boot() + WakeHold);
        at = imsd::engine::WakeAlarmAt(at, call_ || smsOut_, retainsBearer_, addressDue);
        if (wakeTrace_) TraceWake(at);
        if (wakeTimer_.fd == -2 || at == wakeAt_) return;
        if (wakeTimer_.fd < 0) {
            // the timer can be had without an RTC behind it, and then
            // neither wakes the phone nor makes the kernel refuse a suspend:
            // the clock's resolution is what the kernel answers only with one
            timespec res{};
            if (clock_getres(CLOCK_BOOTTIME_ALARM, &res) != 0) {
                Log("no wake alarm (no RTC that can wake the phone): a sleeping phone is not woken for the registration's refresh");
                wakeTimer_.fd = -2;
                return;
            }
            wakeTimer_.fd = timerfd_create(CLOCK_BOOTTIME_ALARM, TFD_CLOEXEC);
            if (wakeTimer_.fd < 0) {
                Log(std::format("no wake alarm ({}): a sleeping phone is not woken for the registration's refresh", std::strerror(errno)));
                wakeTimer_.fd = -2;
                return;
            }
            if (retainsBearer_) Log("wake alarm: a sleeping phone is woken when the registration's refresh is due");
        }
        itimerspec its{};   // all zero disarms
        if (at > 0) {
            its.it_value.tv_sec = static_cast<time_t>(at);
            its.it_value.tv_nsec = static_cast<long>((at - std::floor(at)) * 1e9);
        }
        if (timerfd_settime(wakeTimer_.fd, TFD_TIMER_ABSTIME, &its, nullptr) < 0) {
            Log(std::format("wake alarm not set: {}", std::strerror(errno)));
            return;
        }
        wakeAt_ = at;
    }
    // What the loop arms the alarm for at the end of a turn that took no
    // command off the queue (one that took a command handles it and goes
    // straight to the next turn). A time that has come (a call, a text in
    // flight; a step that is due, which the next turn runs) is armed
    // WakeHold ahead at every such turn: the kernel refuses a suspend
    // that finds an alarm less than two seconds ahead at its check (alarmtimer_suspend),
    // whoever asks for it. For a step that follows a local wait (no
    // packet service, a connect the kernel refused) the policy names the
    // slower look's time: with no call and no text in flight nothing is
    // held then.
    static constexpr double WakeHold = 1.9;
    // WAKE_TRACE=1, a test seam: a line whenever the time the alarm is
    // armed for changes (by the second), with or without a timer to arm (a
    // bench has none). A time under two seconds ahead is "held", said once
    // while it lasts.
    const bool wakeTrace_ = EnvOr("WAKE_TRACE", "0") == "1";
    std::string wakeTraced_;
    void TraceWake(double at) {
        double ahead = at - Boot();
        std::string s = at <= 0 ? "none" : ahead < 2 ? "held under 2 s ahead" : std::format("{:.0f} s on the boot clock", at);
        if (s == wakeTraced_) return;
        wakeTraced_ = s;
        Log(at > 0 && ahead >= 2 ? std::format("wake trace: {} ({:.0f} s ahead)", s, ahead) : std::format("wake trace: {}", s));
    }
    double WakeDue() const {
        bool recovering = portPs_ != 0 && !reg_.callid.empty();   // MaybeReconnect's own condition
        bool renewal = registered_ && !subCallid_.empty() && !subPending_;   // MaybeResubscribe's own, with the live flow
        double now = Boot();
        double at = imsd::engine::WakeAt(now, call_.has_value() || smsOut_.has_value(), !reg_.callid.empty() && sip_.Alive(),
                                         lastRefresh_ + RefreshInterval(), renewal ? subRenewAt_ : 0,
                                         recovering, recovering ? recovery_.WakeTime(now) : 0);
        return at > 0 && at < now + WakeHold ? now + WakeHold : at;
    }
    // A step of the registration that exchanges with the network: the
    // refresh, a reconnect, a fresh registration, the bring-up. The main
    // thread asks for logind's sleep lock while one runs (WorkLock, which a
    // text in flight wants as well; held where logind gives it), so that the step's waits run their
    // awake seconds in one piece; not while the bring-up waits out a hold
    // (WaitForPolicy). For a sleep that begins under a step all the same
    // (logind refused such a lock on the dev phone where a suspend's operation was already running; a suspend
    // told to ignore inhibitors) the alarm stands at most WakeNet ahead
    // while the step waits for the network: set as it begins, and anew
    // before every second of a connect's wait, of the pause before the next
    // try and of a wait for a REGISTER's answer. It fires once, and a wait
    // can outlast the sleep it ended: set every second, it stands again
    // within a second of that wake, for the sleep that may follow. Where there is an alarm the
    // sleep ends there, a lock logind had refused is asked for at its end (one held is kept), and the step goes
    // on. A wait for a helper program (modem or networking tools) has the alarm
    // that stood when it began, once. After the step
    // the loop's own arming takes over again (WakeDue).
    static constexpr double WakeNet = 30;
    struct Step {
        explicit Step(Engine& engine) : e(engine) { e.steps_++; PostWork(true); e.netAlarm_(); }
        ~Step() { e.steps_--; PostWork(false); }
        Step(const Step&) = delete;
        Step& operator=(const Step&) = delete;
        Engine& e;
    };
    int steps_ = 0;   // the steps under way: what a hold's wait pauses (WaitForPolicy)
    bool noServiceTold_ = false;   // the journal has the line of the coverage gap that runs
    // What a step sets the alarm to as it begins and before every second of
    // its waits for the network: WakeNet ahead, also where a call or a text
    // is in flight (the loop's WakeHold needs setting anew within two
    // seconds, which a helper program's wait does not give: under a step
    // the sleep is bounded, not refused).
    const std::function<void()> netAlarm_ = [this] { ArmWake(Boot() + WakeNet); };
    // The connect for a call's resend is no step: no helper program runs
    // under it, and the loop arms again at the end of the turn it runs in.
    // It keeps the loop's hold through its wait, set anew every second.
    const std::function<void()> holdAlarm_ = [this] { ArmWake(Boot() + WakeHold); };
    std::optional<Cmd> PopCmd() {
        std::scoped_lock g(cmdLock_);
        if (cmds_.empty()) return std::nullopt;
        Cmd c = cmds_.front(); cmds_.pop_front();
        return c;
    }

    static std::string ResolveMediaBin() {
        if (const char* e = std::getenv("IMSD_MEDIA")) return e;
        if (!SelfDir.empty()) {
            std::string p = std::format("{}/imsd-media", SelfDir);
            if (access(p.c_str(), X_OK) == 0) return p;
        }
        return "/usr/libexec/imsd-media";
    }

    // Whether a packet from `own` to `peer` runs on one of the two paths of
    // the SA pair on record (imsd::ipsec::OnSaPath). The record is the
    // shell's own: of the pair it set up without an error or read back from
    // the kernel's tables at a resume. It does not ask the kernel again.
    bool InsideSa(const sockaddr_storage& own, const sockaddr_storage& peer) const {
        return imsd::ipsec::OnSaPath(saPaths_, HostOf(own), PortOf(own), HostOf(peer), PortOf(peer));
    }

    // Refresh P-Access-Network-Info from the live serving cell (mmcli 3GPP
    // location). Serving cell changes as the phone moves, so this runs
    // before every REGISTER/INVITE-carrying step; on failure the previous
    // value (possibly empty = header omitted) stays.
    void RefreshPani() {
        auto loc = backend_.ReadModem("--location-get");
        if (auto p = imsd::aka::ParsePani(loc.out)) ctx_.panInfo = *p;
    }

    void SelectApplication(const imsd::aka::SimSelection& sel, const std::optional<imsd::aka::IsimApp>& isim) {
        reg_.slot = sel.slot;
        reg_.aid = usimAid_ = sel.aid;
        // The identity so far is the one TS 23.003 derives from the IMSI,
        // the names of a UE without an ISIM (TS 24.229 5.1.1.1A). When the
        // card's ISIM gives an identity, that one is the card's and the
        // challenge goes to the ISIM. The names can be the operator's own: a US
        // card on AT&T's network holds <IMSI>@private.att.net and
        // one.att.net, and the derived names drew a 480 to the first
        // REGISTER there (2026-11-09; the read of the card 2026-11-23,
        // AGENTS.md §13). An ISIM that gives none leaves the derived
        // identity and the USIM, what 1.2.2 registered with; ISIM=0 asks for
        // that.
        std::optional<imsd::aka::IsimApp> app;
        if (EnvOr("ISIM", "1") == "0") {
            Log("identity: derived from the IMSI (ISIM=0)");
        } else {
            app = isim;
            if (!app) Log("identity: derived from the IMSI (the card has no ISIM application)");
        }
        isimOwed_ = app && !TakeIsimIdentity(*app) ? app : std::nullopt;
    }

    // ---- bring-up: warm resume if an SA + state file exist, else fresh ----
    void BringUp() {
        if (pcscfTarget_.contains(',')) throw std::runtime_error(std::format("PCSCF='{}' must be one address", pcscfTarget_));
        // PCSCF= is accepted in one spelling only: the one `ip` prints (RFC
        // 5952 — what the journal and `ip xfrm` show). Another spelling is
        // refused with the one to use rather than normalised, so the bring-up
        // script, which routes the value as typed, and the daemon agree on it.
        if (std::string raw = EnvOr("PCSCF", ""); !managed_ && !raw.empty()) {
            auto canon = imsd::util::CanonicalIp6(raw);
            if (!canon || *canon != raw) throw std::runtime_error(std::format("PCSCF='{}' is not written as ip prints it; use PCSCF={}", raw, canon.value_or("<one bare IPv6 address, RFC 5952 form>")));
        }
        auto subscription = backend_.Subscriber();
        const auto& sel = subscription.usim;
        const auto& info = subscription.sim;
        const auto& imei = subscription.equipment;
        derivedId_ = imsd::aka::MakeIdentity(info.imsi, info.mcc, info.mnc);
        cardId_ = derivedId_;
        simOperator_ = info.mcc + info.mnc;
        ctx_.local = local_;
        ctx_.ealgOffer = ealgOffer_;
        SetTransport(transport_);
        Log(std::format("SIP transport: {} ({})", TransportName(transport_), sipPolicy_));
        if (crlfKeepalive_ > 0) Log(std::format("CRLF keepalive: every {} s on an idle TCP flow (CRLF_KEEPALIVE)", crlfKeepalive_));
        {
            std::string list;
            for (const std::string& e : ealgOffer_) list += (list.empty() ? "" : ", ") + e;
            Log(std::format("ESP ciphers offered: {}", list));
        }
        // USER_AGENT overrides (some networks fingerprint UAs — setting the
        // stock firmware's build string gives oracle parity, journal/ims.md
        // s53); USER_AGENT= (empty) omits the header.
        ctx_.userAgent = EnvOr("USER_AGENT", std::format("imsd/{}", Version));
        if (imei)
            if (auto urn = imsd::aka::ImeiUrn(*imei)) ctx_.instanceId = *urn;
        if (sel) SelectApplication(*sel, subscription.isim);
        ctx_.id = cardId_;
        if (sel) Log(std::format("SIM slot={} IMSI={} domain={}", sel->slot, info.imsi, ctx_.id.domain));
        ctx_.smsOverIp = smsOverIp_;
        if (smsOverIp_) LoadSmsParameters();
        RefreshPani();

        std::string resume = managed_ ? "0" : EnvOr("RESUME", "auto");
        // A resume that the network refuses (403 after another process
        // registered fresh for the same IMPI, a stale binding, …) is not
        // fatal while there is a fresh target: the fresh registration below
        // replaces its SAs, and only a failed FRESH registration is. With no
        // fresh target the bring-up ends as §7.2 step 1 says.
        // The network's word holds at bring-up as it does in recovery: a
        // hold from before this start is waited out before the resume (a
        // refresh's Retry-After) or the fresh registration (a fresh attempt's
        // schedule or Retry-After, a terminated binding's wait), and so is
        // one the resume itself earns — a refusal's Retry-After, a binding
        // a NOTIFY terminated under it.
        ResumeOutcome outcome = ResumeOutcome::Dead;   // not tried (RESUME=0, or written off before this start): a pair nothing resumes
        if (resume != "0") {
            if (!WaitForPolicy()) throw Stopping{};
            // a registration the network wrote off before this start (the
            // holds carry it) is not resumed: the wait above was the fresh one
            const std::string next = ResumeFailedNext();
            try { if (recovery_.Reconnectable()) { outcome = TryResume(); if (outcome == ResumeOutcome::Done) return; } }
            catch (const RefusedError& e) {
                outcome = ResumeOutcome::Failed;
                CloseFlowAfterWait();
                // the network's word (a Retry-After) reaches the reducer as before;
                // with no fresh target every refusal does — its count travels in
                // the holds, so a restart's refusal is the second (§7.4). With a
                // target a refusal without one feeds nothing: the fresh
                // registration follows at once, not after a self-imposed backoff
                // the fresh path would log as the network's hold
                if (e.retryAfter > 0 || pcscfTarget_.empty()) recovery_.OnReconnectFailure(Boot(), imsd::engine::RegRecovery::Failure::Refused, e.retryAfter, e.status);
                Log(std::format("resume failed: {} — {}", e.what(), ResumeFailedTail(next)));
            }
            catch (const std::exception& e) { outcome = ResumeOutcome::Failed; CloseFlowAfterWait(); Log(std::format("resume failed: {} — {}", e.what(), ResumeFailedTail(next))); }
            // the engine's verdict decides, in one place for both arms: a
            // registration it wrote off (a 403 once a fresh registration is
            // due; a binding a NOTIFY terminated under the re-REGISTER wait,
            // Imsd-Engine.cppm) is nothing to resume any more, and so, with no
            // fresh target, is one whose resume it gives up (a 401, a refusal
            // with a Retry-After, the second refusal — RefusalsBeforeFresh,
            // the count surviving the restart): Dead, taken out below. With a
            // target the fresh registration follows either way.
            if (outcome == ResumeOutcome::Failed && (!recovery_.Reconnectable() || (pcscfTarget_.empty() && recovery_.Fresh()))) outcome = ResumeOutcome::Dead;
        }
        if (pcscfTarget_.empty()) {
            // No fresh registration follows, so a resumable pair is not written
            // off: one whose attempt failed (a silent connect, an
            // unanswered or refused refresh — its Retry-After is in the
            // holds) stays for the restart to resume (the fatal and the
            // retry) — unless the engine's rule wrote the registration off or
            // gave the resume up (a 403 once fresh is due, a NOTIFY-terminated
            // binding; a 401, a refusal with a Retry-After, the second refusal —
            // the count travels in the holds; Dead above); a pair nothing can
            // resume (its UE address left the link, no
            // state file, the file another attempt's or its identity failing
            // the check, written off before this
            // start) is written off and taken out of the kernel by exact key
            // — the fresh registration that would have replaced it does not
            // come — so the next bring-up finds nothing to resume, and the
            // daemon idles (RequestIdle: a clean exit, §7.3): the PCO named no
            // P-CSCF and nothing is configured, a fact until a boot or a
            // start. A discovery that FAILED (the reader did not answer) is
            // no fact: the fatal, and the restart runs it again.
            if (outcome == ResumeOutcome::Dead) { recovery_.OldGone(); RemoveDeadPair(pdnLocal_); saPaths_ = {}; }
            KeepHolds();
            if (outcome == ResumeOutcome::Failed || DiscoveryFailed()) throw std::runtime_error(std::string(NoFreshPcscf));
            RequestIdle(std::string(NoPcscfIdleText)); throw Stopping{};
        }
        // a resume that failed found the stored SAs unusable (and after a
        // reboot there are none): nothing to reconnect over while a deferred
        // fresh registration waits
        recovery_.OldGone();
        portPs_ = 0;
        local_ = pdnLocal_; ctx_.local = local_;
        KeepHolds();
        pcscf_ = pcscfTarget_;
        // the target's host route is imsd's own: the bring-up script routes the
        // first address of its own read, not a list set in /etc/imsd.env nor a
        // route lost with the PDN — the same idempotent replace as a media peer's
        if (!managed_) RunCmd({"ip", Is6(pcscf_) ? "-6" : "-4", "route", "replace", pcscf_, "dev", dev_});
        if (recovery_.Next(Boot()).at > Boot()) Log(std::format("the network's hold stands; {}", NextStep()));
        if (!WaitForPolicy()) throw Stopping{};
        FreshRegister();
    }

    // What a bring-up's resume attempt found: the registration (resumed),
    // no pair of ours in the kernel, a pair nothing can resume, or a
    // resumable pair whose attempt failed — worth a retry.
    enum class ResumeOutcome { Done, None, Dead, Failed };

    ResumeOutcome TryResume() {
        auto state = RunCapture({"ip", "xfrm", "state"});
        auto policy = RunCapture({"ip", "xfrm", "policy"});
        // The registration was made to whatever P-CSCF the kernel's SAs name
        // (the SA setup takes imsd's previous pair out), whatever PCSCF= says
        // today: resume there and move at the next fresh registration — a
        // fresh one now would cost the registration, on KPN with the
        // 21-minute refusal. A route to it exists while the netdev lives;
        // the replace covers a target that changed under a running phone.
        auto peer = imsd::ipsec::SaPeer(policy.out);
        if (!peer) return ResumeOutcome::None;
        if (*peer != pcscf_) {
            bool listed = *peer == pcscfTarget_ || std::ranges::find(pcscfCandidates_, *peer) != pcscfCandidates_.end();
            Log(pcscfTarget_.empty()
                ? std::format("pcscf: resuming on {}, the registration's SA peer (no P-CSCF configured or discovered)", *peer)
                : std::format("pcscf: resuming on {}, the registration's SA peer; the next fresh registration goes to {}{}", *peer, pcscfTarget_, listed ? "" : " (the peer is not in today's list)"));
            pcscf_ = *peer;
        }
        auto sa = imsd::ipsec::ParseExistingSa(state.out, policy.out, pcscf_, local_);
        // The registration may sit on another address of the link: before
        // 0.3.10 imsd registered on the kernel's temporary one (ims ledger
        // F18). Resume there while it is still up — a restart, an upgrade
        // among them, keeps the registration for the price of a re-REGISTER,
        // where a fresh one is an AKA run, a new SA pair and, when KPN
        // refuses it, the old registration and a 21-minute wait (KPN
        // refuses a fresh pair on an address whose registration is live and
        // has accepted one on another address of the link meanwhile; other
        // carriers' rules are unknown) — and move at the next fresh
        // registration.
        if (!sa) {
            for (const std::string& other : imsd::ipsec::SaLocals(state.out, pcscf_)) {
                if (other == local_ || !OnLink(dev_, other)) continue;
                sa = imsd::ipsec::ParseExistingSa(state.out, policy.out, pcscf_, other);
                if (!sa) continue;
                Log(std::format("the registration's SAs are on {}, not the PDN's own address {}: resuming there until the next fresh registration", other, local_));
                local_ = other; ctx_.local = other;
                break;
            }
        }
        if (!sa) { Log(std::format("the SA pair to {} has no SA on an address of {}: nothing to resume", pcscf_, dev_)); return ResumeOutcome::Dead; }
        // the peer's host route is imsd's own once the SAs are confirmed (a peer
        // named by a pair that is not ours gets no route into the PDN), whether
        // or not the bring-up script routed the same address — idempotent
        if (!managed_) RunCmd({"ip", Is6(pcscf_) ? "-6" : "-4", "route", "replace", pcscf_, "dev", dev_});
        auto ps = LoadState();
        if (!ps || !ps->callid) { Log(std::format("no reg state file; {}", ResumeDeadNext())); return ResumeOutcome::Dead; }
        // A file another attempt left behind — one that got through the SA
        // setup and did not live to record, to this or another P-CSCF — names
        // another SA pair than the kernel's (its spi_uc/spi_us; a 0.3.x file
        // carries them too): its dialog is that attempt's, and a Call-ID
        // cannot be rebuilt from an SA (the Security-Verify can —
        // ChooseResumeSecurityVerify).
        if (imsd::ipsec::FileNamesAnotherPair(ps->spiUc, ps->spiUs, sa->spiUc, sa->spiUs)) {
            Log(std::format("the state file names another SA pair ({:#x}/{:#x}{}) than the kernel's ({:#x}/{:#x} to {}): another attempt's; {}",
                            static_cast<std::uint32_t>(*ps->spiUc), static_cast<std::uint32_t>(*ps->spiUs),
                            ps->pcscf && !ps->pcscf->empty() ? std::format(" to {}", imsd::util::CanonicalAddr(*ps->pcscf)) : std::string(),
                            sa->spiUc, sa->spiUs, pcscf_, ResumeDeadNext()));
            return ResumeOutcome::Dead;
        }
        // The registration's identity is the one it was made under, whatever
        // the card gives today: the file's since 1.2.3, and for an older file
        // the derived one, under which 1.2.2 registered. A file whose three
        // names are no identity imsd can write names a registration nothing
        // can refresh, whatever else the file holds: judged before the
        // transport, as the file of another attempt is.
        imsd::aka::Identity made = derivedId_;
        if (ps->impi || ps->domain || ps->impu) {
            auto filed = imsd::aka::IsimIdentity(derivedId_, ps->impi.value_or(""), ps->domain.value_or(""), ps->impu.value_or(""));
            if (!filed) { Log(std::format("the state file's identity is not one imsd can register; {}", ResumeDeadNext())); return ResumeOutcome::Dead; }
            made = *filed;
        }
        // The registration's transport is what the P-CSCF knows; a resume
        // must reuse it. A forced policy that disagrees means a fresh start
        // — decided before anything from the file is adopted.
        Transport t = ps->transport.value_or("TCP") == "UDP" ? Transport::Udp : Transport::Tcp;
        if (sipPolicy_ != "auto" && t != transport_) { Log(std::format("state file transport differs from SIP_TRANSPORT; {}", ResumeFailedNext())); return ResumeOutcome::Failed; }
        if (!SameNames(made, cardId_))
            Log(std::format("identity: the registration to resume was made under private identity {}, home domain {}, public identity {}; it keeps them until the next fresh registration, which takes the card's", made.impi, made.domain, made.impu));
        ctx_.id = made;
        reg_.id = made;

        route_ = ps->route.value_or(std::format("<sip:{};lr>", imsd::util::HostPort(pcscf_, sa->portPs)));
        // No fallback identity: an empty ppi omits P-Preferred-Identity and
        // is re-learned from the next 200's P-Associated-URI.
        ppi_ = ps->ppi.value_or("");
        // The Security-Verify the protected REGISTERs, the reg-event
        // SUBSCRIBE and the INVITEs echo: the 401's whole Security-Server
        // list (RFC 3329 §2.3.1), from the state file since 0.3.12, or the
        // one-mechanism entry rebuilt from the SA — Imsd:Ipsec chooses
        // (ChooseResumeSecurityVerify). The rebuilt entry names the pair's
        // own algorithms: KPN's answer to the default offer in the same
        // bytes, not a list such as O2's six,
        // which the RFC has the server answer with a 494; a refused resume
        // registers fresh where there is a fresh target (§7.2 step 1 otherwise).
        auto rsv = imsd::ipsec::ChooseResumeSecurityVerify(ps->securityServer.value_or(""), *sa, ealgOffer_);
        ss_ = rsv.value;
        using Source = imsd::ipsec::ResumeSecurityVerify::Source;
        switch (rsv.source) {
        case Source::Stored:
            Log(std::format("Security-Verify from the state file ({} mechanism{})", rsv.mechanisms, rsv.mechanisms == 1 ? "" : "s"));
            break;
        case Source::NoneStored:
            Log("state file holds no Security-Server (a pre-0.3.12 file, or a list the file cannot hold): Security-Verify rebuilt from the SA as one mechanism");
            break;
        case Source::OtherSa:
            Log(std::format("state file's Security-Server names another SA pair than the one in the kernel (spi-s {} vs {}): Security-Verify rebuilt from the SA as one mechanism",
                            rsv.storedSpiPs ? std::to_string(*rsv.storedSpiPs) : "none", sa->spiPs));
            break;
        }
        // The public identity our requests are signed with (From) — restored
        // here so a call placed before the refresh 200 re-learns it does not
        // fall back to the identity's own (for a registration made under the
        // derived names, the temporary IMPU).
        ctx_.aor = ps->aor.value_or("");
        ctx_.route = route_; ctx_.ppi = ppi_; ctx_.securityServer = ss_;
        ctx_.portUc = PortUc; ctx_.portUs = PortUs;
        Log(std::format("RESUME via existing SA (cseq {})", ps->cseq.value_or(1)));

        portPs_ = sa->portPs;
        saPaths_ = {local_, pcscf_, sa->portPs, sa->portPc};
        SetTransport(t);
        // Local refusals (TIME_WAIT after a restart) keep retrying; two
        // silences mean the flow is not coming back — fresh instead.
        if (!sip_.Connect(local_, PortUc, pcscf_, sa->portPs, transport_, 10, 2, netAlarm_)) {
            Log(std::format("resume connect failed; {}", ResumeFailedNext()));
            return ResumeOutcome::Failed;
        }
        if (transport_ == Transport::Tcp) recovery_.OnNetworkAnswered();
        reg_.callid = *ps->callid;
        reg_.ftag = ps->ftag.value_or("");
        // The refresh must carry the SAME Contact URI as the stored binding;
        // an absent key means the binding predates the oracle diff and used
        // the IMSI (the empty-contactUser fallback).
        reg_.contactUser = ps->contactUser.value_or("");
        ctx_.contactUser = reg_.contactUser;
        reg_.cseq = ps->cseq.value_or(1);
        reg_.spiUc = static_cast<std::uint32_t>(ps->spiUc.value_or(sa->spiUc));
        reg_.spiUs = static_cast<std::uint32_t>(ps->spiUs.value_or(sa->spiUs));
        reg_.expiry = ps->expiry.value_or(0);
        reg_.securityServer = ss_;
        reg_.authNonce = ps->authNonce.value_or(""); reg_.authCnonce = ps->authCnonce.value_or(""); reg_.authResponse = ps->authResponse.value_or("");
        if (reg_.authNonce.empty()) Log("state file holds no challenge answer (pre-0.3.11): the refresh carries an empty digest");
        auto [okMsg, used] = Reregister(reg_.callid, reg_.ftag, reg_.cseq + 1);
        reg_.cseq = used;
        ReadLifetime(okMsg, reg_.expiry);
        UpdateRouteAndPpi(okMsg);
        LogBindings(okMsg);
        PersistState(reg_, route_, ppi_, ctx_.aor, ctx_.transport, pcscf_);
        Log("REGISTERED (resumed + true-refreshed)");
        return ResumeOutcome::Done;
    }

    // The registrar's 200 OK echoes EVERY current binding for the implicit
    // set — the network's own view. Log them: a stale binding at a dead
    // SLAAC address is still tried by terminating routing until it expires.
    void LogBindings(const std::string& ok) {
        for (auto ct : imsd::sip::Headers(ok, "Contact"))
            Log(std::format("binding: {}", ct));
    }

    // The ISIM application's identity for the card: when the three files
    // read and pass the check it is the card's, and the challenge goes to
    // the ISIM. The journal's `identity:` line says which way it went.
    bool TakeIsimIdentity(const imsd::aka::IsimApp& app) {
        std::string state = app.state.empty() ? "unknown" : app.state;
        std::string why;
        auto id = backend_.ReadIsimIdentity(reg_.slot, app, derivedId_, why);
        if (!id) {
            Log(std::format("identity: derived from the IMSI: the ISIM application (state {}) gave none — {}", state, why));
            return false;
        }
        cardId_ = *id;
        reg_.aid = app.aid;
        Log(std::format("identity: the ISIM's (application state {}): private identity {}, home domain {}, public identity {}; {}",
                        state, id->impi, id->domain, id->impu,
                        SameNames(cardId_, derivedId_) ? "the names the IMSI gives" : std::format("not the names the IMSI gives (home domain {})", derivedId_.domain)));
        return true;
    }

    // A fresh registration. The attempt mints its own Contact user-part into
    // ctx_ for its REGISTERs; on any failure the stored binding's comes back,
    // so requests over the existing SA meanwhile (a reconnect, a refresh)
    // carry the binding the network knows. reg_ takes the new one on the 200.
    // The identity goes the same way: the attempt registers the card's
    // (cardId_), and on a failure the one ctx_ held before it comes back —
    // a resumed registration's can be another than the card's (TryResume).
    void FreshRegister() {
        saReplaced_ = false;
        imsd::aka::Identity before = ctx_.id;
        try { FreshRegisterAttempt(); }
        catch (...) {
            ctx_.contactUser = reg_.contactUser;
            ctx_.id = before;
            throw;
        }
    }

    void FreshRegisterAttempt() {
        Log("FRESH registration");
        if (!SameNames(ctx_.id, cardId_))
            Log(std::format("identity: the fresh registration takes the card's: private identity {}, home domain {}, public identity {}", cardId_.impi, cardId_.domain, cardId_.impu));
        ctx_.id = cardId_;
        // Oracle diff (journal/ims.md s53): stock's Contact user-part is a
        // fresh UUID per registration, not the IMSI. Minted before reg1 so
        // both REGISTERs and the stored binding carry the same URI.
        std::string contactUser = imsd::util::Uuid4(rng_);
        ctx_.contactUser = contactUser;
        Log(std::format("contact user-part: {}", contactUser));
        std::string callidReg = std::format("{}@{}", rng_.Token(16), local_);
        std::string ftag = rng_.Token(8);
        std::uint32_t spiUc = rng_.UInt(0x10000, 0xFFFFFFF);
        std::uint32_t spiUs = rng_.UInt(0x10000, 0xFFFFFFF);
        ctx_.portUc = PortUc; ctx_.portUs = PortUs; ctx_.initPort = InitPort;

        // reg1 over UDP from the init port -> 401
        int fam = Is6(local_) ? AF_INET6 : AF_INET;
        int us = socket(fam, SOCK_DGRAM, 0);
        int one = 1; setsockopt(us, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        sockaddr_storage la; socklen_t ll = MakeAddr(local_, InitPort, la);
        if (bind(us, reinterpret_cast<sockaddr*>(&la), ll) != 0) {
            close(us); throw std::runtime_error("bind init port failed");
        }
        std::string reg1 = imsd::msg::BuildRegisterInitial(ctx_, callidReg, ftag, rng_.Token(16), spiUc, spiUs);
        sockaddr_storage pa; socklen_t pl = MakeAddr(pcscf_, pcscfPort_, pa);
        using imsd::network::RegistrationStep;
        using imsd::network::RecordStep;
        if (sendto(us, reg1.data(), reg1.size(), 0, reinterpret_cast<sockaddr*>(&pa), pl) !=
            static_cast<ssize_t>(reg1.size())) {
            close(us);
            throw std::runtime_error("send initial REGISTER failed");
        }
        if (managed_) RecordStep(RegistrationStep::Initial);
        std::string resp = AwaitInitialFinal(us, callidReg);
        if (managed_) RecordStep(RegistrationStep::Challenge, imsd::sip::Status(resp).value_or(0));
        if (auto st1 = imsd::sip::Status(resp); st1 != 401) {
            DumpRaw("imsd-register-fail.raw", resp);
            std::string what = std::format("expected 401, got {}", imsd::sip::RefusalSummary(resp));
            if (st1 && *st1 >= 300) throw RefusedError(what, *st1, imsd::sip::RetryAfter(resp).value_or(0));
            throw std::runtime_error(what);
        }
        auto nonceB64 = QuotedAfter(resp, "nonce=\"");
        if (!nonceB64) throw std::runtime_error("no nonce in 401");
        auto raw = imsd::util::FromBase64(*nonceB64);
        if (!raw || raw->size() < 32) throw std::runtime_error("bad nonce");
        std::vector<std::uint8_t> rand16(raw->begin(), raw->begin() + 16);
        std::vector<std::uint8_t> autn16(raw->begin() + 16, raw->begin() + 32);
        // Every Security-Server instance is one comma-list (RFC 3261
        // §7.3.1); the joined value is what Security-Verify echoes — RFC
        // 3329 §2.3.1 wants the whole list back, not the chosen entry.
        auto ssLines = imsd::sip::Headers(resp, "Security-Server");
        if (ssLines.empty()) throw std::runtime_error("no Security-Server");
        ss_.clear();
        for (std::string_view line : ssLines) {
            if (!ss_.empty()) ss_ += ',';
            ss_ += line;
        }
        Log(std::format("Security-Server: {}", ss_));
        // Algorithms from the mechanism ParseSecurityServer selects against
        // our offer, SPIs/ports from the entry carrying them (O2 lists
        // six and marks one; ims ledger F11). An answer we cannot use is a
        // deferral on the throttle schedule, not a fatal: a fatal restarts
        // imsd every RestartSec, an initial REGISTER each time.
        auto ss = imsd::ipsec::ParseSecurityServer(ss_, "hmac-sha-1-96", ealgOffer_);
        if (!ss) throw ThrottledError("Security-Server has no ipsec-3gpp mechanism");
        const imsd::ipsec::SecurityMechanism& mech = ss->Selected();
        const imsd::ipsec::SecurityMechanism& carrier = ss->Carrier();
        Log(std::format("selected mechanism {} of {}{}: {}", ss->selected + 1, ss->mechanisms.size(), ss->offerMatched ? "" : " (none matches our offer; taking the P-CSCF's)", mech.text));
        if (ss->carrier != ss->selected) Log(std::format("SPIs/ports from mechanism {}: {}", ss->carrier + 1, carrier.text));
        if (carrier.spiPs == 0u) throw ThrottledError("fresh-SA throttle active (spi-s=0)");
        if (!carrier.spiPs || !carrier.spiPc || !carrier.portPs || !carrier.portPc) throw ThrottledError("Security-Server carries no spi-c/spi-s/port-c/port-s");
        std::string alg = mech.alg.empty() ? "hmac-sha-1-96" : mech.alg;   // absent: what we offered
        std::string ealg = imsd::ipsec::NormalizeEalg(mech.ealg);          // absent: the null cipher (RFC 3329)
        if (!imsd::ipsec::KernelAuth(alg)) throw ThrottledError(std::format("Security-Server alg={} unsupported", alg));
        if (!imsd::ipsec::KnownEalg(ealg)) throw ThrottledError(std::format("Security-Server ealg={} unsupported", ealg));
        if (!mech.prot.empty() && mech.prot != "esp") throw ThrottledError(std::format("Security-Server prot={} unsupported", mech.prot));
        if (!mech.mod.empty() && mech.mod != "trans") throw ThrottledError(std::format("Security-Server mod={} unsupported", mech.mod));
        std::uint32_t spiPs = *carrier.spiPs;
        std::uint32_t spiPc = *carrier.spiPc;
        int portPs = *carrier.portPs;
        int portPc = *carrier.portPc;
        Log(std::format("SA: alg={} ealg={}{} spi-c={} spi-s={} port-c={} port-s={}", alg, ealg, mech.ealg.empty() ? " (absent)" : "", spiPc, spiPs, portPc, portPs));

        auto aka = Authenticate(rand16, autn16);
        if (!aka) throw std::runtime_error("USIM AKA failed");

        if (managed_) RecordStep(RegistrationStep::Card);
        // install the IPsec SA pair
        imsd::ipsec::SaParams sp;
        sp.local = local_; sp.pcscf = pcscf_;
        sp.ik = aka->ik; sp.ck = aka->ck;
        sp.spiUc = spiUc; sp.spiUs = spiUs; sp.spiPc = spiPc; sp.spiPs = spiPs;
        sp.portUc = PortUc; sp.portUs = PortUs; sp.portPs = portPs; sp.portPc = portPc;
        sp.alg = alg;
        sp.ealg = ealg;
        // imsd's previous pair out first, each entry by its key — not `ip xfrm …
        // flush`: another IPsec user's entries (a policy-based VPN's) stay (§12)
        saPaths_ = {};
        {
            auto state = RunCapture({"ip", "xfrm", "state"});
            auto policy = RunCapture({"ip", "xfrm", "policy"});
            if (managed_ && (state.rc || policy.rc)) throw ThrottledError("IPsec state unavailable");
            if (!RunOwnXfrmDeletes(imsd::ipsec::OwnXfrmDeleteCommands(state.out, policy.out, local_)) && managed_)
                throw ThrottledError("IPsec cleanup failed");
        }
        saReplaced_ = true;   // from here on the old registration's SAs are gone
        bool installed = true;
        for (auto& cmd : imsd::ipsec::BuildSetupCommands(sp)) {
            if (managed_) {
                ownsSa_ = true;
                bool ok = cmd.at(2) == "state" ? imsd::network::InstallState(cmd)
                                                : cmd.at(2) == "policy" && RunCmd(cmd) == 0;
                if (!ok) {
                    RemoveDeadPair(local_);
                    throw ThrottledError("IPsec setup failed");
                }
            } else {
                int rc = RunCmd(cmd);
                if (rc != 0) { Log(std::format("{} -> rc {}", RedactKeys(cmd), rc)); installed = false; }
            }
        }
        if (managed_) RecordStep(RegistrationStep::Security);
        if (installed) saPaths_ = {local_, pcscf_, portPs, portPc};

        ctx_.securityServer = ss_;
        portPs_ = portPs;
        // The fallback is for a P-CSCF that never served TCP. Once a TCP
        // registration has succeeded on this phone (the state file records
        // it), a silent connect is an outage, not a policy — two unanswered
        // SYNs during a radio gap must not become a second initial REGISTER
        // (the throttle trigger on KPN).
        bool tcpKnownGood = false;
        if (auto ps = LoadState(); ps && ps->callid.has_value()) {
            std::string t = ps->transport.value_or("TCP");
            tcpKnownGood = (t == "TCP");
            // A phone whose last registration was UDP goes straight to UDP:
            // a TCP probe on every boot would be a second initial REGISTER
            // per boot on a carrier that never answers it.
            if (sipPolicy_ == "auto" && t == "UDP" && transport_ == Transport::Tcp) {
                Log("state file records a UDP registration; skipping the TCP probe");
                SetTransport(Transport::Udp);
            }
        }
        bool autoTcp = (sipPolicy_ == "auto" && transport_ == Transport::Tcp && !tcpKnownGood);
        if (!sip_.Connect(local_, PortUc, pcscf_, portPs, transport_, 10, autoTcp ? 2 : 0, netAlarm_)) {
            if (autoTcp) {
                // Two unanswered TCP connects: treat the P-CSCF as UDP-only
                // and register again over UDP — a new challenge and a new SA
                // pair (the SA setup takes this one out), same ports.
                Log("protected TCP connect unanswered; registering fresh over UDP");
                SetTransport(Transport::Udp);
                FreshRegisterAttempt();
                return;
            }
            throw std::runtime_error(std::format("protected {} connect failed", TransportName(transport_)));
        }
        Log(std::format("protected leg over {}", TransportName(transport_)));

        std::string cnonce = rng_.Token(16);
        std::string response = imsd::aka::DigestAkav1(*nonceB64, aka->res, cnonce, ctx_.id.regUri, ctx_.id.impi, ctx_.id.domain);
        std::string auth = imsd::msg::AuthAka(ctx_, *nonceB64, cnonce, response);
        std::string reg2 = imsd::msg::BuildRegisterProtected(ctx_, callidReg, ftag, rng_.Token(16), 2, spiUc, spiUs, auth);
        if (!sip_.Send(reg2)) throw std::runtime_error("send protected REGISTER failed");
        if (managed_) RecordStep(RegistrationStep::Protected);
        std::string ok = AwaitFinal(callidReg, 2, "protected REGISTER");
        if (managed_) RecordStep(RegistrationStep::Accepted, imsd::sip::Status(ok).value_or(0));
        if (auto st = imsd::sip::Status(ok); st != 200) {
            DumpRaw("imsd-register-fail.raw", ok);
            throw RefusedError(std::format("REGISTER refused: {}", imsd::sip::RefusalSummary(ok)), *st, imsd::sip::RetryAfter(ok).value_or(0));
        }
        reg_.callid = callidReg; reg_.ftag = ftag; reg_.cseq = 2;
        reg_.contactUser = contactUser;
        reg_.id = ctx_.id;
        reg_.spiUc = spiUc; reg_.spiUs = spiUs;
        reg_.authNonce = *nonceB64; reg_.authCnonce = cnonce; reg_.authResponse = response;
        reg_.securityServer = ss_;
        ReadLifetime(ok, 0);
        DumpRaw("imsd-register-200.raw", ok);
        // The Route for everything over this registration is the P-CSCF it
        // was made at — never a previous one's, after a move from the
        // resumed peer — unless the 200 carries a Service-Route, which
        // UpdateRouteAndPpi puts in its place.
        route_ = std::format("<sip:{};lr>", imsd::util::HostPort(pcscf_, portPs));
        UpdateRouteAndPpi(ok);
        LogBindings(ok);
        ctx_.route = route_; ctx_.ppi = ppi_;
        PersistState(reg_, route_, ppi_, ctx_.aor, ctx_.transport, pcscf_);
        Log("REGISTERED (fresh)");
    }

    // Closes the flow of a REGISTER wait that failed. A call that arrived
    // under the wait (AwaitFinal dispatches requests) ends with it: a 486
    // while the flow still carries one, and the bus told.
    void CloseFlowAfterWait() {
        if (call_) {
            Log(std::format("call {} arrived under a registration that failed; ending it", call_->Uni()));
            Execute(call_->OnHangup());
            MaybeDropCall();
            if (call_) { Execute(call_->Abandon("registration failed")); MaybeDropCall(); }
        }
        sip_.Close();
    }

    // The final of the REGISTER (callid, cseq) just sent, within 12 s of
    // the send or of its last provisional. A request arriving on the client
    // flow meanwhile (a NOTIFY, an OPTIONS) is dispatched and answered, not
    // read as the reply; a provisional of our own transaction keeps the
    // wait going; a response to our reg-event SUBSCRIBE or to one of our MESSAGEs is handled as the
    // run loop handles it, any other transaction's is ignored. Throws
    // when nothing answers or the flow dies under a dispatched request.
    std::string AwaitFinal(const std::string& callid, long cseq, std::string_view what) {
        std::string want = std::format("{} REGISTER", cseq);
        double deadline = Mono() + 12.0;
        for (;;) {
            double left = deadline - Mono();
            // the alarm is set anew before every second of the wait (Step)
            auto m = left > 0 ? sip_.RecvMsg(left, netAlarm_) : std::nullopt;
            if (!m) throw std::runtime_error(std::format("no reply to {}", what));
            auto st = imsd::sip::Status(*m);
            if (!st) {
                reply_ = [this](const std::string& r) { sip_.Send(r); };
                DispatchRequest(*m);
                if (!sip_.Alive()) throw std::runtime_error(std::format("flow closed while awaiting the {} reply", what));
                continue;
            }
            if (!imsd::sip::ResponseOf(*m, callid, want)) {
                if (!OnSubscribeResponse(*m, *st) && !OnSmsResponse(*m, *st)) Log(std::format("ignoring a response to another transaction while awaiting the {} reply", what));
                continue;
            }
            recovery_.OnNetworkAnswered();   // a response to our REGISTER, whatever it says: the network is in reach
            if (*st >= 200) return *m;
            Log(std::format("{} -> {} (provisional); waiting for the final", what, *st));
            deadline = Mono() + 12.0;
        }
    }

    // The final of the unprotected REGISTER (callid, CSeq 1) on the init
    // socket, within 8 s of the send or of its last provisional. The socket
    // is bound to the init port, not connected: what else it delivers — a
    // late final of an earlier attempt, a stray datagram — is skipped,
    // never judged as the reply, and logged with its source port unless it
    // holds nothing but line breaks. A datagram is framed as on the other
    // sockets (RFC 3261 18.3; DatagramMessage), but a request gets no
    // answer here, whole or cut short: the socket is that REGISTER's own.
    // Closes the socket; throws when nothing answers.
    std::string AwaitInitialFinal(int us, const std::string& callid) {
        double deadline = Mono() + 8.0;
        char buf[65535];
        for (;;) {
            double left = deadline - Mono();
            if (left <= 0) break;
            // in pieces of a second, the alarm set anew before each (Step)
            netAlarm_();
            left = std::min(left, 1.0);
            long sec = static_cast<long>(left);
            long usec = static_cast<long>((left - static_cast<double>(sec)) * 1e6);
            if (sec == 0 && usec == 0) usec = 1000;
            timeval tv{sec, usec};
            setsockopt(us, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
            sockaddr_storage src; socklen_t sl = sizeof src;
            ssize_t n = recvfrom(us, buf, sizeof buf, 0, reinterpret_cast<sockaddr*>(&src), &sl);
            if (n < 0) {
                // a piece is over, or the receive was interrupted (EINTR: by
                // a suspend's freeze, after which the kernel takes a poll up
                // again but not a datagram receive under a timeout; by a stop and a
                // continue; by a signal handled here): the deadline is looked at above
                if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                break;
            }
            const int sp = PortOf(src);
            std::string why;
            auto framed = imsd::sip::DatagramMessage(std::string_view(buf, static_cast<std::size_t>(n)), &why);
            if (!framed) {
                if (!why.empty()) Log(std::format("UDP: {} on the init port, from port {} — ignored", why, sp));
                continue;
            }
            std::string m = std::move(*framed);
            if (!imsd::sip::ResponseOf(m, callid, "1 REGISTER")) {
                std::string_view sv = m;
                Log(std::format("ignoring a datagram on the init port from port {} that is not the unprotected REGISTER's reply: {}", sp, sv.substr(0, sv.find("\r\n"))));
                continue;
            }
            int st = *imsd::sip::Status(m);
            recovery_.OnNetworkAnswered();
            if (st >= 200) { close(us); return m; }
            Log(std::format("unprotected REGISTER -> {} (provisional); waiting for the final", st));
            deadline = Mono() + 8.0;
        }
        close(us);
        throw std::runtime_error("no 401 to unprotected REGISTER");
    }

    // A reregistration over the (resumed or live) SA, TS 24.229 5.1.1.4.2:
    // the same Call-ID and Contact, CSeq+1, the Authorization of the last
    // successful authentication, a Security-Client with new SPIs and a new
    // client port for the SA pairs a re-authentication would set up (the
    // server port stays, TS 33.203 7.4.0), the Security-Verify (the 401's
    // list, kept in the state file since 0.3.12 so a resumed registration
    // echoes it too; a resume from an older file sends the one entry
    // rebuilt from the kernel's SA). Returns (200 msg, used cseq). A 401
    // asks for re-authentication over temporary SAs on the proposed ports,
    // which imsd does not do: it is thrown as a refusal whose recovery is a
    // fresh registration (RegRecovery's 401 rule). Every refresh of the
    // pre-0.3.11 shape on record from O2 UK — an initial registration's
    // empty digest, the in-use SPIs — was refused 503 (2026-09-24 under
    // 0.3.9, 2026-10-08 under 0.3.10) while the fresh registrations that
    // followed were accepted; KPN accepted both shapes without a challenge.
    std::pair<std::string, long> Reregister(const std::string& callid, const std::string& ftag, long cseq) {
        std::string auth = reg_.authNonce.empty() ? imsd::msg::AuthEmpty(ctx_)
                                                  : imsd::msg::AuthAka(ctx_, reg_.authNonce, reg_.authCnonce, reg_.authResponse);
        std::uint32_t spiUc = 0, spiUs = 0;
        do spiUc = rng_.UInt(0x10000, 0xFFFFFFF); while (spiUc == reg_.spiUc || spiUc == reg_.spiUs);
        do spiUs = rng_.UInt(0x10000, 0xFFFFFFF); while (spiUs == reg_.spiUc || spiUs == reg_.spiUs || spiUs == spiUc);
        std::string reg = imsd::msg::BuildRegisterProtected(ctx_, callid, ftag, rng_.Token(16), cseq, spiUc, spiUs, auth, PortUcNext);
        if (!sip_.Send(reg)) throw std::runtime_error("send re-REGISTER failed");
        // Sent, the number is used, whatever comes back: the next REGISTER
        // on this Call-ID carries a higher one (RFC 3261 10.2), where a
        // registrar that took this one and whose answer did not arrive
        // refuses the same number (10.3 step 7; KPN answered 482 Loop
        // Detected where, by 1.2.4's code, two re-REGISTERs carried an
        // unanswered refresh's: the dev phone, 2026-11-25). After a restart
        // too: the state file has the number before the answer is waited for.
        reg_.cseq = cseq;
        PersistState(reg_, route_, ppi_, ctx_.aor, ctx_.transport, pcscf_);
        std::string m = AwaitFinal(callid, cseq, "re-REGISTER");
        auto st = imsd::sip::Status(m);
        if (st == 200) return {m, cseq};
        DumpRaw("imsd-register-fail.raw", m);
        if (st == 401) throw RefusedError(std::format("re-REGISTER challenged: {}; re-authentication asked, the next registration is a fresh one", imsd::sip::RefusalSummary(m)), 401, imsd::sip::RetryAfter(m).value_or(0));
        throw RefusedError(std::format("re-REGISTER refused: {}", imsd::sip::RefusalSummary(m)), *st, imsd::sip::RetryAfter(m).value_or(0));
    }

    void UpdateRouteAndPpi(const std::string& okMsg) {
        // an empty Service-Route value carries no route: ignored like a
        // missing header, so the fallback Route the caller set stands
        auto svcAll = imsd::sip::Headers(okMsg, "Service-Route");
        decltype(svcAll) svc;
        for (auto& v : svcAll) if (!v.empty()) svc.push_back(v);
        if (svc.empty()) Log("200: no Service-Route (route stays P-CSCF)");
        if (!svc.empty()) {
            std::string r;
            for (std::size_t i = 0; i < svc.size(); i++) { r += svc[i]; if (i + 1 < svc.size()) r += ", "; }
            route_ = r; ctx_.route = r;
            Log(std::format("200 Service-Route: {}", r));
        }
        for (auto p : imsd::sip::Headers(okMsg, "Path"))
            Log(std::format("200 Path: {}", p));
        auto pau = imsd::sip::Headers(okMsg, "P-Associated-URI");
        if (pau.empty()) Log("200: NO P-Associated-URI");
        for (auto a : pau)
            Log(std::format("200 P-Associated-URI: {}", a));
        for (auto a : imsd::sip::Headers(okMsg, "P-Associated-URI")) {
            std::size_t lt = a.find("<tel:");
            if (lt != std::string_view::npos) {
                std::size_t gt = a.find('>', lt);
                ppi_ = std::string(a.substr(lt + 1, gt - lt - 1));
                ctx_.ppi = ppi_;
                break;
            }
        }
        // default public identity for self-targeted requests (reg-event
        // SUBSCRIBE): first sip: P-Associated-URI entry, else the tel: one
        // (the temporary IMPU is barred for anything but REGISTER)
        for (auto a : imsd::sip::Headers(okMsg, "P-Associated-URI")) {
            std::size_t lt = a.find("<sip:");
            if (lt != std::string_view::npos) {
                std::size_t gt = a.find('>', lt);
                ctx_.aor = std::string(a.substr(lt + 1, gt - lt - 1));
                break;
            }
        }
        if (ctx_.aor.empty() && !ppi_.empty()) ctx_.aor = ppi_;
        if (ppi_.empty()) Log("200: no tel: P-Associated-URI — P-Preferred-Identity omitted");
        Log(std::format("self AOR: {}", ctx_.aor.empty() ? ctx_.id.impu : ctx_.aor));
    }

    // AKA in the card: the challenge to the application that goes with the
    // card's identity (reg_.aid: the ISIM when the identity was read from it,
    // else the USIM), over a UIM logical channel. The command is the same in
    // both: AUTHENTICATE with P2 '81' is the 3G context of a USIM (TS 31.102
    // 7.1.2) and the IMS AKA context of an ISIM (TS 31.103 7.1.2), and both
    // answer RES, CK and IK under tag DB.
    // An ISIM that gives no result is not the end of the attempt: the same
    // card's USIM is asked, where 1.2.2 sent every challenge.
    std::optional<imsd::aka::AkaResult> Authenticate(std::span<const std::uint8_t> rand16, std::span<const std::uint8_t> autn16) {
        std::string what;
        auto result = backend_.Authenticate(reg_.slot, reg_.aid, rand16, autn16, what);
        if (!result && reg_.aid != usimAid_) {
            Log(std::format("AKA: the ISIM application gave no result ({}); asking the USIM", what));
            result = backend_.Authenticate(reg_.slot, usimAid_, rand16, autn16, what);
        }
        if (!result) Log(std::format("AKA: no result ({})", what));
        return result;
    }

    // ---- keepalive refresh (only while idle) ------------------------------
    void MaybeRefresh(double resumed) {
        if (call_ || reg_.callid.empty()) return;
        if (!sip_.Alive()) return;   // MaybeReconnect owns dead-flow recovery
        double due = lastRefresh_ + RefreshInterval();
        if (!imsd::engine::RenewalDue(Boot(), lastRefresh_, due, resumed)) return;
        Step step(*this);
        try {
            RefreshPani();
            auto [msg, used] = Reregister(reg_.callid, reg_.ftag, reg_.cseq + 1);
            reg_.cseq = used;
            ReadLifetime(msg, reg_.expiry);
            PersistState(reg_, route_, ppi_, ctx_.aor, ctx_.transport, pcscf_);
            Log(std::format("keepalive re-REGISTER ok (cseq {})", used));
            OnRegistered();
            if (managed_ && retainsBearer_)
                std::println(std::cerr, "imsd: IMS registration renewed{}", resumed && resumed < due ? " on early resume" : "");
        } catch (const RefusedError& e) {
            // The network refused the refresh: the recovery policy counts it
            // — a refusal with a Retry-After of at least a second, or a 401
            // (the refresh throws a challenge as a refusal), makes the fresh
            // registration the next step, behind any wait the network set; a
            // refusal with neither gets one more refresh first, a second
            // refusal then escalates — and the flow is dropped so the next
            // step runs after the wait.
            Log(std::format("keepalive re-REGISTER failed: {}", e.what()));
            CloseFlowAfterWait();
            RecoveryFailed(imsd::engine::RegRecovery::Failure::Refused, e.retryAfter, "keepalive refresh refused", e.status);
        } catch (const std::exception& e) {
            // A dead flow or a silent P-CSCF: the recovery is the same as a
            // daemon restart's — drop the flow and let MaybeReconnect re-run
            // the connect + true-refresh sequence at once.
            Log(std::format("keepalive re-REGISTER failed: {}", e.what()));
            CloseFlowAfterWait();
        }
        lastRefresh_ = Boot();
        lastKa_ = Mono();
    }

    // The protected client flow can die under us while the SA and the
    // registration stay valid — a CSFB excursion resets it, a P-CSCF may drop
    // an idle flow — which is exactly the state a daemon restart resumes from
    // (s51: "restart-to-recover"). Do what the restart does, in place:
    // reconnect the TCP leg over the existing SA and true-refresh. When that
    // keeps failing — the network refuses the refresh, or nothing answers —
    // do the rest of what a restart does: register fresh. RegRecovery holds
    // the thresholds and the pacing (a dead PDN must not turn this into a
    // hot loop; a carrier that refuses fresh SAs must not be hammered).
    void MaybeReconnect() {
        CheckVoiceFlow();
        if (call_ || sip_.Alive() || portPs_ == 0 || reg_.callid.empty()) return;
        auto plan = recovery_.Next(Boot());
        if (plan.at > Boot()) return;
        if (plan.step == imsd::engine::RegRecovery::Step::Fresh) FreshRecover();
        else ReconnectCycle();
    }

    // A client flow found dead under an outgoing call whose INVITE has had
    // no response and no CANCEL (CallMachine::Unanswered) is reopened, once
    // for each INVITE the call sends, and that INVITE sent again: a flow the
    // network had
    // forgotten is reset at the first bytes sent on it, and those may be a
    // call's. No REGISTER goes first: the registration and its SAs stand
    // (not where the network has ended the binding: RegRecovery's
    // Reconnectable, and then nothing is reopened), and TS 33.203 7.1 has a
    // UE that has no TCP connection towards the P-CSCF set one up before it
    // sends a request. One connect, which waits 12 s for an answer; where
    // it fails, and where the flow dies again under the resent INVITE, the
    // call ends (CallMachine::OnFlowLost), and the recovery policy takes
    // the flow up when the call is gone (MaybeReconnect).
    void MaybeResendInvite() {
        if (!call_ || sip_.Alive() || !call_->Unanswered()) return;
        bool ok = false;
        if (recovery_.Reconnectable() && call_->ResendDue()) {
            Log(std::format("call {}: the client flow died before any response to the INVITE; reopening it", call_->Uni()));
            sip_.Abort();
            ok = sip_.Connect(local_, PortUc, pcscf_, portPs_, transport_, /*tries=*/1, 0, holdAlarm_) && Execute(call_->OnFlowReopened());
        }
        if (!ok && call_ && !call_->Terminated()) Execute(call_->OnFlowLost());
        MaybeDropCall();
    }

    // The policy's next step, as the journal line: what, and when.
    std::string NextStep() {
        auto plan = recovery_.Next(Boot());
        double in = plan.at - Boot();
        std::string what = plan.step == imsd::engine::RegRecovery::Step::Fresh ? "fresh registration" : "reconnect over the existing SA";
        if (in <= 0) return std::format("next: {} now", what);
        if (in >= 60) return std::format("next: {} in {:.0f} min", what, in / 60);
        return std::format("next: {} in {:.0f} s", what, in);
    }

    // ModemManager's word on the phone's own service, as ims-pdn-up.sh reads
    // it (`mmcli -K`). False only when the modem clearly has none: a state
    // short of registered, or packet service detached. Anything else —
    // ModemManager not answering, a state or packet-service value this
    // code does not know — counts as service: the network's silence, not
    // the phone's, is the default.
    bool PacketServiceUp() {
        auto r = backend_.ReadModem("-K");
        auto field = [&](std::string_view key) -> std::string {
            std::size_t at = r.out.find(key);
            if (at == std::string::npos) return {};
            std::size_t end = r.out.find('\n', at);
            if (end == std::string::npos) end = r.out.size();
            std::size_t colon = r.out.find(':', at);
            if (colon == std::string::npos || colon > end) return {};
            std::string v = r.out.substr(colon + 1, end - colon - 1);
            while (!v.empty() && v.front() == ' ') v.erase(v.begin());
            while (!v.empty() && (v.back() == ' ' || v.back() == '\r')) v.pop_back();
            return v;
        };
        std::string state = field("modem.generic.state "), ps = field("modem.3gpp.packet-service-state ");
        for (const char* down : {"failed", "initializing", "locked", "disabled", "disabling", "enabling", "enabled", "searching"})
            if (state == down) return false;
        return ps != "detached";
    }

    // A cycle that failed while the modem reports no packet service is the
    // phone's silence, not the network's: not counted, retried on the
    // local-refusal pace like a connect() the kernel refused — a radio gap
    // across a refresh must not escalate to a fresh registration, which KPN
    // refuses while the old one is live, and drops it for.
    void CoverageGap(std::string_view what) {
        if (registered_) { registered_ = false; EmitStatus(true); }
        recovery_.OnLocalRefusal(Boot(), imsd::engine::RegRecovery::Local::NoService);
        Log(std::format("{} while the modem reports no packet service: not counted; {}", what, NextStep()));
    }

    // While the modem reports no packet service the recovery tries nothing
    // (this is its look before a reconnect cycle and before a fresh
    // registration of its own; a bring-up does not ask): a reconnect would wait for answers that cannot come (over TCP
    // two connects of 12 s, over UDP the re-REGISTER's 12 s), and a fresh registration its first REGISTER's 8 s, with the sleep
    // lock held. The policy looks again LocalRetry on while the phone is
    // awake, and wakes a sleeping one for a look at its slower pace
    // (RegRecovery::WakeTime). One line where the modem is found without
    // service, and again after a look that found it with. The modem's word
    // does not start the gap's count over: only the network's answer does
    // (RegRecovery::OnNetworkAnswered: the shell's calls and the policy's
    // own). The look asks ModemManager, which can take its time: the alarm
    // stands under it. A dead flow's socket that is still open does not
    // outlive the look: left open through the wait a TCP one is readable at every
    // turn of the loop (its end of file, its error), which would then spin
    // instead of waiting, and a Dial's INVITE would be written into it.
    // Abort, as at a call's reopen: a TCP FIN sent into a gap would hold the
    // address pair against the reconnect after it, as a step's own close after an unanswered wait does (CloseFlowAfterWait). (A recovery step runs
    // on a dead flow only: MaybeReconnect.)
    bool NoService(std::string_view what) {
        netAlarm_();
        if (PacketServiceUp()) { noServiceTold_ = false; return false; }
        sip_.Abort();
        if (registered_) { registered_ = false; EmitStatus(true); }
        recovery_.OnLocalRefusal(Boot(), imsd::engine::RegRecovery::Local::NoService);
        if (!noServiceTold_) {
            Log(std::format("the modem reports no packet service: {} waits until it has it again", what));
            noServiceTold_ = true;
        }
        return true;
    }

    void ReconnectCycle() {
        using F = imsd::engine::RegRecovery::Failure;
        if (NoService("the reconnect")) return;
        Log("client flow dead; reconnecting");
        Step step(*this);
        sip_.Close();
        if (!sip_.Connect(local_, PortUc, pcscf_, portPs_, transport_, /*tries=*/2, 0, netAlarm_)) {
            if (AddressGone()) return;
            if (sip_.LastConnectLocal()) {
                if (registered_) { registered_ = false; EmitStatus(true); }
                recovery_.OnLocalRefusal(Boot());
                return;
            }
            if (!PacketServiceUp()) { CoverageGap("P-CSCF silent"); return; }
            RecoveryFailed(F::Silent, 0, "P-CSCF silent");
            return;
        }
        // a TCP connect the P-CSCF answered: the network is in reach (a
        // UDP "connect" says nothing of it; there a REGISTER's response
        // does, in AwaitFinal)
        if (transport_ == Transport::Tcp) recovery_.OnNetworkAnswered();
        try {
            RefreshPani();
            auto [msg, used] = Reregister(reg_.callid, reg_.ftag, reg_.cseq + 1);
            reg_.cseq = used;
            ReadLifetime(msg, reg_.expiry);
            UpdateRouteAndPpi(msg);
            LogBindings(msg);
            PersistState(reg_, route_, ppi_, ctx_.aor, ctx_.transport, pcscf_);
            Log("reconnected + re-registered");
            OnRegistered();
        } catch (const RefusedError& e) {
            Log(std::format("reconnect re-REGISTER failed: {}", e.what()));
            CloseFlowAfterWait();
            RecoveryFailed(F::Refused, e.retryAfter, "refresh refused", e.status);
        } catch (const std::exception& e) {
            Log(std::format("reconnect re-REGISTER failed: {}", e.what()));
            CloseFlowAfterWait();
            // the binding terminated under the wait (the flow closed, or
            // under a call the wait timed out): that verdict named the next
            // step, this is no silence
            if (!recovery_.Reconnectable()) return;
            if (!PacketServiceUp()) { CoverageGap("refresh unanswered"); return; }
            RecoveryFailed(F::Silent, 0, "refresh unanswered");
        }
    }

    // A failed reconnect + refresh cycle: the status goes unregistered, the
    // policy decides whether the next step is another cycle or a fresh
    // registration, and when.
    void RecoveryFailed(imsd::engine::RegRecovery::Failure f, long retryAfter, std::string_view what, int status = 0) {
        if (registered_) { registered_ = false; EmitStatus(true); }
        bool wasReconnectable = recovery_.Reconnectable();
        recovery_.OnReconnectFailure(Boot(), f, retryAfter, status);
        KeepHolds();
        Log(std::format("{} ({} refused, {} silent cycles){}; {}", what, recovery_.refusals, recovery_.silentCycles,
                        wasReconnectable && !recovery_.Reconnectable() ? std::format(" — the old registration is gone ({})", status) : "", NextStep()));
    }

    // The rest of what a restart does, in place: a new Call-ID, a new
    // challenge, a new SA pair (FreshRegister takes the old ones out), then
    // the post-registration steps. A refused or throttled attempt waits on
    // the throttle schedule (a wait no Dial cuts short — on KPN a refused
    // attempt costs the old registration) and a silent one on the
    // short backoff. The attempt's flow is closed whichever way it failed;
    // past the SA setup the old registration's SAs are gone with it, so
    // nothing is retried until the next fresh attempt.
    void FreshRecover() {
        using F = imsd::engine::RegRecovery::Failure;
        if (NoService("the fresh registration")) return;
        Log(std::format("registering fresh (recovery attempt {})", recovery_.freshAttempts + 1));
        Step step(*this);
        sip_.Close();
        saReplaced_ = false;   // this attempt's, whatever fails first
        // the subscription dialog is the registration's and goes with the
        // attempt; a retry the network scheduled (its Retry-After) stands
        // until a fresh registration replaces the old one; an attempt that
        // fails before the SA setup leaves the old registration and that
        // retry standing
        subCallid_.clear(); subPending_ = false; subRenewAt_ = 0;
        // a registration resumed on an older address (a pre-0.3.10 temporary
        // one) moves to the PDN's own address here, server ports included;
        // an attempt that fails before the SA setup leaves that registration
        // standing, so it moves back to it — the P-CSCF too, once the address
        // verdict below says the registration still stands
        if (pcscfTarget_.empty()) { RequestRestart(std::string(NoFreshPcscf)); return; }
        std::string fromPcscf = pcscf_;
        if (pcscf_ != pcscfTarget_) {
            Log(std::format("the fresh registration moves from P-CSCF {} to {}", pcscf_, pcscfTarget_));
            pcscf_ = pcscfTarget_;
        }
        std::string from = local_;
        if (local_ != pdnLocal_) {
            Log(std::format("the fresh registration moves from {} to the PDN's own address {}", local_, pdnLocal_));
            MoveTo(pdnLocal_);
        }
        // the fresh target's host route, imsd's own (BringUp's fresh path does the same)
        if (!managed_) RunCmd({"ip", Is6(pcscf_) ? "-6" : "-4", "route", "replace", pcscf_, "dev", dev_});
        bool ok = false;
        try {
            RefreshPani();
            // an ISIM that has given no identity since the bring-up is asked
            // again: its names can be the only ones the network takes
            if (isimOwed_ && TakeIsimIdentity(*isimOwed_)) isimOwed_.reset();
            FreshRegister();
            subRetryAt_ = 0;   // a new registration: its subscription starts afresh
            OnRegistered();
            ok = true;
            Log("recovered by a fresh registration");
        } catch (const ThrottledError& e) {
            FreshAttemptFailed(F::Throttled, 0, std::format("fresh registration deferred: {}", e.what()));
        } catch (const RefusedError& e) {
            FreshAttemptFailed(F::Refused, e.retryAfter, std::format("fresh registration refused: {}", e.what()));
        } catch (const std::exception& e) {
            FreshAttemptFailed(F::Silent, 0, std::format("fresh registration failed: {}", e.what()));
        }
        if (!ok && !quit_.load() && recovery_.Reconnectable() && local_ != from) {
            if (OnLink(dev_, from)) {
                Log(std::format("back on {}: the old registration stands until the next fresh attempt", from));
                MoveTo(from);
            } else {
                recovery_.OldGone();
                KeepHolds();   // the verdict outlives a restart like the hold it goes with
                Log(std::format("{} has left {}: the registration on it is gone; staying on {}; {}", from, dev_, local_, NextStep()));
            }
        }
        // after the address verdict: a registration just declared gone has
        // no P-CSCF to go back to
        if (!ok && !quit_.load() && recovery_.Reconnectable() && pcscf_ != fromPcscf) {
            Log(std::format("back to P-CSCF {}: the old registration stands until the next fresh attempt", fromPcscf));
            pcscf_ = fromPcscf;
        }
    }

    // Our address for everything from here on: the flow, the server ports,
    // the requests' Via and Contact, the media leg.
    void MoveTo(const std::string& addr) {
        server_.CloseAll();
        local_ = addr; ctx_.local = addr;
        server_.Open(local_);
    }

    // After a failed fresh attempt, in recovery or at bring-up: the
    // attempt's flow closed (a refused protected REGISTER leaves it open),
    // the policy told, and its next step logged.
    void FreshAttemptFailed(imsd::engine::RegRecovery::Failure f, long retryAfter, const std::string& what) {
        CloseFlowAfterWait();
        if (!OnLink(dev_, local_)) Log(what);   // said before the address's own line: a refusal is always in the journal
        if (AddressGone()) return;
        bool wasReconnectable = recovery_.Reconnectable();
        recovery_.OnFreshFailure(Boot(), f, retryAfter, saReplaced_);
        KeepHolds();
        Log(std::format("{}{}; {}", what, wasReconnectable && !recovery_.Reconnectable() ? " — the old registration is gone" : "", NextStep()));
    }

    // After a failed recovery step: has our address left the link? An
    // older registration's address (a pre-0.3.10 temporary one that
    // expired) takes that registration with it: imsd moves to the PDN's
    // own address and the policy's fresh step runs there, every wait it
    // holds included. The PDN's own address leaving means the PDN went
    // away — no retry brings it back; a restart runs the PDN bring-up
    // again. True when the step that failed has nothing left to do.
    bool AddressGone() {
        if (OnLink(dev_, local_)) return false;
        if (local_ != pdnLocal_ && OnLink(dev_, pdnLocal_)) {
            if (registered_) { registered_ = false; EmitStatus(true); }
            std::string from = local_;
            recovery_.OldGone();
            MoveTo(pdnLocal_);
            KeepHolds();   // the caller returns before its own write
            Log(std::format("{} is no longer on {}: the registration on it is gone; on the PDN's own address {} now; {}", from, dev_, local_, NextStep()));
            return true;
        }
        RequestRestart(std::format("{} is no longer on {}", local_, dev_));
        return true;
    }

    // Leave through systemd, which runs ims-pdn-up.sh
    // again and registers on the PDN's own address.
    void RequestRestart(const std::string& why) {
        StopWakes();
        auto ev = std::make_unique<Event>();
        ev->type = Event::Type::Fatal; ev->text = why;
        PostEvent(std::move(ev));
    }

    // Leave cleanly: nothing to do (§7.3); the
    // unit stays inactive until the next boot or a manual start.
    void RequestIdle(const std::string& why) {
        StopWakes();
        auto ev = std::make_unique<Event>();
        ev->type = Event::Type::Idle; ev->text = why;
        PostEvent(std::move(ev));
    }

    void ReadLifetime(std::string_view response, long previous) {
        auto expires = imsd::sip::GrantedExpires(response);
        reg_.expiry = expires.value_or(previous);
        if (provideVoice_) grantUntil_ = imsd::provider::GrantDeadline(Boot(), expires, previous);
    }

    // After a registration succeeds — bring-up, a keepalive refresh, a
    // reconnect + refresh, or a fresh recovery: the status (a signal only
    // when it changes), the timers, the recovery policy, the reg-event
    // subscription.
    void OnRegistered() {
        recovery_.OnSuccess();
        closeFlowWhenIdle_ = false;   // this registration's flow stands, whatever a verdict said of the one before
        KeepHolds();
        bool was = registered_;
        registered_ = true;
        EmitStatus(!was);
        lastRefresh_ = Boot(); lastKa_ = Mono();
        // a refresh or a reconnect opens no subscription dialog while imsd
        // holds one for the registration or has a retry scheduled; a fresh
        // registration (or a start) has none yet, and a fresh attempt drops
        // the one it holds before it sends. A retry already scheduled (the
        // network's Retry-After, the backoff) is MaybeResubscribe's to send,
        // not a registration's to bring forward — nor to start its backoff
        // over: that resets with a subscription that starts afresh here, or
        // is accepted
        if (subCallid_.empty() && !subPending_ && subRetryAt_ == 0) { subRetryDelay_ = 60; SubscribeRegEvent(); }
    }

    // Subscribe to the reg event package (TS 24.229 5.1.1.3): one dialog per
    // registration, sent over the registration flow; the S-CSCF's immediate
    // NOTIFY (logged in DispatchRequest) is the network's own view of our
    // bindings. Failure is non-fatal — registration is unaffected.
    void SubscribeRegEvent() {
        subRetryAt_ = 0; subRenewAt_ = 0;
        subCallid_ = std::format("{}@{}", rng_.Token(16), local_);
        std::string sub = imsd::msg::BuildSubscribeReg(ctx_, subCallid_, rng_.Token(8), rng_.Token(16));
        if (sip_.Send(sub)) { Log("reg-event SUBSCRIBE sent"); subPending_ = true; subSentAt_ = Mono(); }
        else { Log("reg-event SUBSCRIBE send failed"); subCallid_.clear(); ScheduleResubscribe(0); }
    }

    // A response on the client flow that belongs to our reg-event
    // SUBSCRIBE, wherever the flow is read (the run loop, a REGISTER
    // wait). False when it is not ours.
    bool OnSubscribeResponse(const std::string& msg, int st) {
        if (subCallid_.empty() || imsd::sip::Header(msg, "Call-ID") != subCallid_) return false;
        if (!imsd::sip::Header(msg, "CSeq").value_or("").ends_with("SUBSCRIBE")) return false;
        if (st >= 300) {
            Log(std::format("reg-event SUBSCRIBE refused: {}", imsd::sip::RefusalSummary(msg)));
            DumpRaw("imsd-subscribe-fail.raw", msg);
            subPending_ = false; subCallid_.clear();
            ScheduleResubscribe(imsd::sip::RetryAfter(msg).value_or(0));
        } else {
            Log(std::format("reg-event SUBSCRIBE -> {}", st));
            if (st >= 200) {
                DumpRaw("imsd-subscribe-200.raw", msg); subPending_ = false; subRetryDelay_ = 60;
                if (auto e = imsd::sip::GrantedExpires(msg)) ArmSubscriptionRenewal(*e);
            }
        }
        return true;
    }

    // The subscription is part of being registered (TS 24.229 5.1.1.3): a
    // refused or unanswered SUBSCRIBE is retried, 60 s doubling to 10 min
    // (a Retry-After wins), and a subscription the S-CSCF ends is renewed.
    // Until now one failure left the daemon deaf to the network's view of
    // its binding — O2 UK 2026-09-24: SUBSCRIBE 500, the registration
    // killed 8 s later, nothing heard.
    void ScheduleResubscribe(long retryAfter) {
        double wait = std::max(subRetryDelay_, static_cast<double>(std::min(retryAfter, imsd::engine::RegRecovery::RetryAfterMax)));
        subRetryDelay_ = std::min(subRetryDelay_ * 2, 600.0);
        subRetryAt_ = Mono() + wait;
        Log(std::format("reg-event: next SUBSCRIBE in {:.0f} s", wait));
    }
    void MaybeResubscribe(double resumed) {
        if (subPending_ && Mono() - subSentAt_ > 32) {   // Timer F: no final at all
            Log("reg-event SUBSCRIBE unanswered");
            subPending_ = false; subCallid_.clear();
            ScheduleResubscribe(0);
        }
        if (call_ || !registered_ || !sip_.Alive()) return;
        if (!subCallid_.empty() && !subPending_ &&
            imsd::engine::RenewalDue(Boot(), subGrantedAt_, subRenewAt_, resumed)) {
            // the granted lifetime is running out: a new dialog (the S-CSCF
            // closes the previous one — KPN with noresource), on the same
            // registration
            Log("reg-event: the subscription nears its expiry; subscribing anew");
            subCallid_.clear(); subRenewAt_ = 0;
            SubscribeRegEvent();
            return;
        }
        if (subRetryAt_ == 0 || Mono() < subRetryAt_) return;
        SubscribeRegEvent();
    }

    // The network granted the subscription `expires` seconds (a SUBSCRIBE
    // 2xx, a NOTIFY's Subscription-State): subscribe anew 10 min before the
    // end, or halfway through a shorter grant.
    void ArmSubscriptionRenewal(long expires) {
        double ahead = expires > 1200 ? expires - 600.0 : expires / 2.0;
        subGrantedAt_ = Boot();
        subRenewAt_ = subGrantedAt_ + imsd::engine::RefreshDelay(std::max(ahead, 30.0), expires, managed_ && retainsBearer_);
        Log(std::format("reg-event: subscription granted {} s; renewed in {:.0f} s", expires, subRenewAt_ - Boot()));
    }

    // The network's view of our binding (RFC 3680 reginfo), read from any
    // reg-event NOTIFY — a subscription an earlier process left behind
    // carries the same account (O2, 2026-09-24: the previous dialog's NOTIFY
    // reached a restarted daemon whose own SUBSCRIBE had just got 500). A
    // binding the registrar terminated needs a new registration: the
    // policy decides when (TS 24.229 5.4.1.5, 5.1.1.7 — now for deactivated
    // and expired, after retry-after for probation, on the refusal schedule
    // for rejected and unregistered). Active or not listed: nothing to do.
    // Subscription state is per dialog: only our live dialog's end is ours
    // to renew, unless the binding went with it.
    void OnRegEventNotify(const std::string& msg, std::string_view body) {
        using S = imsd::sip::RegInfoContact::State;
        auto c = imsd::sip::RegInfoContactState(body, imsd::msg::ContactUser(ctx_));
        bool bindingGone = false;
        if (c.state == S::Terminated) {
            bindingGone = true;
            if (registered_) { registered_ = false; EmitStatus(true); }
            // a call lives on the client flow: the flow closes when the
            // call is dropped, not under it — the call goes on, or the
            // network releases it, and the fresh step follows the call as
            // every other recovery step does
            if (call_) closeFlowWhenIdle_ = true;
            else
                sip_.Close();
            subCallid_.clear(); subPending_ = false; subRetryAt_ = 0; subRenewAt_ = 0;
            recovery_.OnBindingTerminated(Boot(), c.event, c.retryAfter);
            KeepHolds();
            Log(std::format("reg-event: our binding is terminated ({}); {}", c.event, NextStep()));
        } else if (c.state == S::Active) {
            Log("reg-event: our binding is active");
        }
        auto ss = imsd::sip::Header(msg, "Subscription-State");
        std::string_view callid = imsd::sip::Header(msg, "Call-ID").value_or("");
        bool ours = !subCallid_.empty() && callid == subCallid_;
        if (ss && ss->starts_with("active") && ours)
            if (auto e = IntAfter(*ss, "expires=")) ArmSubscriptionRenewal(*e);
        if (ss && ss->starts_with("terminated") && !ours && !bindingGone) {
            Log(std::format("reg-event: an earlier subscription ({}) ended ({}); ours ({}) stands", callid, *ss, subCallid_.empty() ? "none" : subCallid_));
        } else if (ss && ss->starts_with("terminated") && !bindingGone) {
            // RFC 6665 §4.1.3: renew after deactivated, timeout, giveup and
            // probation (after its retry-after, on the 60 s retry floor); not after rejected
            // or noresource. KPN's S-CSCF ends a registration's previous
            // subscription with noresource when a new one replaces it (dev
            // phone 2026-09-25, Call-IDs compared); the 2026-09-24 reading
            // that it ends every subscription came from opening a new one
            // at every refresh and taking that closure for our own
            std::string reason;
            if (auto r = ss->find("reason="); r != std::string_view::npos) {
                std::string_view v = ss->substr(r + 7);
                reason = std::string(v.substr(0, v.find_first_of(";, \t\r")));
            }
            subCallid_.clear(); subPending_ = false; subRenewAt_ = 0;
            if (reason == "deactivated" || reason == "timeout" || reason == "giveup" || reason == "probation") {
                Log(std::format("reg-event: subscription ended ({}); renewing", *ss));
                ScheduleResubscribe(IntAfter(*ss, "retry-after=").value_or(0));
            } else {
                Log(std::format("reg-event: subscription ended ({}); the next refresh subscribes anew", *ss));
            }
        }
    }

    // ---- command handling -------------------------------------------------
    void RefuseDial(const Cmd& c) {
        PostAdded(CallInfo{c.uni, c.arg, "terminated", "error", NowEpoch(), 0});
        PostState(c.uni, "terminated", "error");
        PostDeleted(c.uni);
    }

    // A Dial while a call exists: refused, unless it is an emergency dial,
    // which preempts whatever exists (TS 22.101) — released, and abandoned
    // if it lingers awaiting a CANCEL's 487 (the late final is ignored by
    // Call-ID mismatch). False when the dial was refused.
    bool ClearForDial(const Cmd& c, bool emergency) {
        if (!call_) return true;
        if (!emergency) {
            Log(std::format("dial({}) refused: call in progress", c.arg));
            RefuseDial(c);
            return false;
        }
        Log(std::format("emergency dial: preempting call {}", call_->Uni()));
        Execute(call_->OnHangup());
        MaybeDropCall();
        if (call_) { Execute(call_->Abandon("preempted by emergency dial")); MaybeDropCall(); }
        return true;
    }

    void HandleCmd(const Cmd& c) {
        if (c.kind == Cmd::Kind::Stop) { quit_.store(true); return; }
        if (c.kind == Cmd::Kind::Dial || c.kind == Cmd::Kind::DialRegistered) {
            bool emergency = Emergency(c.arg);
            const bool ordinary = c.kind == Cmd::Kind::DialRegistered;
            // A provider dial is for the current grant only. It must not
            // preempt a call, trigger recovery or run after a new REGISTER.
            auto stale = [&] {
                return ordinary && (emergency || !registered_ || !sip_.Alive() ||
                                    !VoiceAvailable() || c.voiceUntil != voiceUntil_.load());
            };
            if (stale()) return RefuseDial(c);
            if (!ClearForDial(c, emergency)) return;
            // a dead client flow fails the INVITE instantly — give the
            // recovery path one immediate shot first: user action cuts the
            // backoff short, never a wait the network imposed (a
            // Retry-After, the schedule after a refused or throttled fresh
            // attempt, the one after a binding the network rejected or
            // unregistered, probation's retry-after — the policy keeps those).
            // The shot's REGISTER wait dispatches
            // requests, so an incoming call may have arrived under it: the
            // same rule again.
            if (!sip_.Alive()) {
                recovery_.OnDial(); MaybeReconnect();
                if (!ClearForDial(c, emergency)) return;
            }
            RefreshPani();
            if (stale()) return RefuseDial(c);
            if (emergency)
                Log(std::format("EMERGENCY dial ({}): urn:service:sos over the live registration, "
                                "fallback plain INVITE — stage 1, no emergency registration/PDN; "
                                "carrier-side behavior UNVERIFIED", c.arg));
            call_.emplace(ctx_, rng_, c.uni, c.arg, rtpPort_, precond_, emergency, codecs_,
                          ordinary ? imsd::msg::DialPlan::OrdinaryVoice : imsd::msg::DialPlan::Legacy);
            CallInfo info{c.uni, c.arg, "dialing", "outgoing", NowEpoch(), 0};
            PostAdded(info);
            bool ok = Execute(call_->Start());
            if (!ok && call_ && !call_->Terminated()) { Execute(call_->Fail("error")); }
            MaybeDropCall();
        } else if (c.kind == Cmd::Kind::HangUp) {
            if (call_ && call_->Uni() == c.uni) { Execute(call_->OnHangup()); MaybeDropCall(); }
        } else if (c.kind == Cmd::Kind::Accept) {
            if (call_ && call_->Uni() == c.uni) { Execute(call_->OnAccept()); MaybeDropCall(); }
            else Log(std::format("Accept({}) ignored: no such ringing call", c.uni));
        } else if (c.kind == Cmd::Kind::Hold || c.kind == Cmd::Kind::Resume) {
            if (!call_ || call_->Uni() != c.uni || call_->Terminated()) return;
            const bool hold = c.kind == Cmd::Kind::Hold;
            auto actions = call_->OnHold(hold);
            if (actions.empty()) {
                PostState(c.uni, hold ? "active" : "held", hold ? "hold-failed" : "resume-failed");
            } else if (!Execute(actions)) {
                Execute(call_->OnHoldSendFailed());
            }
        } else if (c.kind == Cmd::Kind::Dtmf) {
            if (call_ && call_->Uni() == c.uni) Execute(call_->OnDtmf(c.arg));
            else Log(std::format("SendDtmf({}, '{}') ignored: no such call", c.uni, c.arg));
        } else if (c.kind == Cmd::Kind::SendSms) {
            QueueSms(c);
        }
    }

    // ---- SMS over IP (§7.9) ---------------------------------------------

    // The service centre a submission is addressed to (TS 24.341 5.3.1.2
    // NOTE 1, NOTE 4): SMSC= when set, else EF_SMSP's TS-Service-Centre-
    // Address (its validity period comes along). Without one a Send fails
    // with the reason. A service centre is an international number: the
    // MESSAGE's target is built from it (ScPsi), never guessed from a
    // dialled form, so a service centre ScPsi makes nothing of — national,
    // or with a '*' or '#' among the digits — is refused here, on ScPsi's
    // own word, and never announced.
    // EF_PSISMSC (a PSI of the SC configured by the operator, ahead of
    // EF_SMSP in 5.3.1.2 NOTE 1's order) is not read.
    void LoadSmsParameters() {
        scAddress_.clear(); smsc_.clear(); smsValidity_.reset();
        if (!smscOverride_.empty()) {
            auto a = imsd::sms::Address::ForNumber(smscOverride_);   // digits, * and #: the BCD table's a, b, c are not dialled (2026-10-18)
            auto lv = a ? imsd::sms::EncodeRpAddress(*a) : std::nullopt;
            if (!lv) Log(std::format("sms: SMSC='{}' is not a number; SMS over IP cannot submit", smscOverride_));
            else if (!imsd::msg::ScPsi(a->Number(), ctx_.id.domain)) Log(std::format("sms: SMSC='{}' is not an international number (+ and digits); SMS over IP cannot submit", smscOverride_));   // the predicate the MESSAGE's target is built with: a '*' or '#' ForNumber dials is no service centre
            else { scAddress_ = *lv; smsc_ = a->Number(); Log(std::format("sms: service centre {} (SMSC=)", smsc_)); }
        } else {
            auto p = backend_.ReadSmsp();
            if (!p) Log("sms: no service centre: EF_SMSP record 1 unreadable or without one; SMS over IP cannot submit (SMSC= in /etc/imsd.env names one)");
            else if (!imsd::msg::ScPsi(p->scNumber, ctx_.id.domain)) Log(std::format("sms: EF_SMSP's service centre '{}' is not an international number (+ and digits); SMS over IP cannot submit (SMSC= in /etc/imsd.env names one)", p->scNumber));
            else {
                scAddress_ = p->scAddress; smsc_ = p->scNumber; smsValidity_ = p->validity;
                Log(std::format("sms: service centre {} (EF_SMSP{}){}", smsc_, p->alpha.empty() ? std::string() : std::format(" '{}'", p->alpha),
                                p->validity ? std::format(", validity period 0x{:02x}", *p->validity) : std::string()));
            }
        }
        Log("SMS over IP: on (+g.3gpp.smsip advertised: short messages the network delivers over IMS arrive here)");
    }

    // A Send from the bus: queued behind the message in flight (one
    // submission at a time on the flow), or failed, when the engine takes
    // it up while imsd is not registered or its flow is down — it is not
    // held for a recovery step, and the sender hears why. A queued message
    // starts when the one before it ends, without this check.
    void QueueSms(const Cmd& c) {
        if (!registered_ || !sip_.Alive()) {
            PostSmsState(c.uni, imsd::engine::SmsStateFailed, registered_ ? "the flow to the P-CSCF is down" : "imsd is not registered");
            return;
        }
        imsd::engine::SmsOutbound::Params p;
        p.number = c.arg;
        p.text = c.text;
        p.scTarget = imsd::msg::ScPsi(smsc_, ctx_.id.domain).value_or(std::string());   // empty without a service centre: Start fails the message with the reason
        p.scAddress = scAddress_;
        p.validity = smsValidity_;
        p.statusReport = c.statusReport;
        smsPending_.emplace_back(c.uni, std::move(p));
        StartNextSms();
    }

    // The queued messages start while none is in flight: one, and the next
    // when that one ended at its start (Start refused it, or the flow
    // refused its send) — in a loop, so a queue of such messages costs no
    // stack.
    void StartNextSms() {
        while (!smsOut_ && !smsPending_.empty()) {
            auto [id, p] = std::move(smsPending_.front());
            smsPending_.pop_front();
            p.tpMr = tpMr_; p.rpMr = rpMr_; p.concatRef = concatRef_;
            const bool wantsReport = p.statusReport;
            const std::string destination = p.number;
            smsOut_.emplace(ctx_, rng_, smsSubmitted_, id, std::move(p));
            PostWork(true);   // the work's lock while it is in flight: its waits count awake seconds
            auto actions = smsOut_->Start(Mono());
            // on record from the start — the SC may deliver segment 1 and report on
            // it while segment 2 is still in flight — and only for a message that
            // asked for a report, with its destination: a report is matched by
            // TP-MR and recipient, and the message gets a word for the whole
            // (no TP-MRs when Start failed: nothing on record)
            if (wantsReport) reports_.Sent(smsOut_->Id(), destination, smsOut_->TpMrs());
            const std::size_t segments = smsOut_->Segments();
            tpMr_ = static_cast<std::uint8_t>(tpMr_ + segments);
            if (segments > 0) SaveTpMr(tpMr_);
            if (segments > 1) concatRef_++;
            for (const auto& a : actions)
                if (a.type == imsd::engine::SmsAction::Type::SendClient) DumpRaw("imsd-message-out.raw", a.text);
            ExecuteSms(actions);
            if (smsOut_ && smsOut_->Done()) EndSms();
        }
    }

    // The message in flight has ended: the RP-MR counter goes on after the
    // last it used (every MESSAGE built for it took one, a repeat too).
    void EndSms() {
        rpMr_ = smsOut_->NextRpMr();
        smsOut_.reset();
        PostWork(false);
    }

    // The message in flight ended: the next queued message starts (its
    // TP-MRs went on record when it started).
    void AfterSms() {
        if (!smsOut_ || !smsOut_->Done()) return;
        EndSms();
        StartNextSms();
    }

    void ExecuteSms(const std::vector<imsd::engine::SmsAction>& actions) {
        using T = imsd::engine::SmsAction::Type;
        bool inFlightFailed = false;
        for (const auto& a : actions) {
            switch (a.type) {
                case T::SendClient:
                    if (!sip_.Send(a.text)) {
                        if (smsOut_ && imsd::sip::Header(a.text, "Call-ID") == smsOut_->CallId()) inFlightFailed = true;
                        else Log("sms: delivery report not sent: the flow to the P-CSCF is down");
                    }
                    break;
                case T::SendResponse:
                    if (reply_) reply_(a.text);
                    break;
                case T::Received: PostSmsReceived(a.received); break;
                case T::StatusReport: OnStatusReport(a.report); break;
                case T::State: OnSubmissionWord(a.id, a.state, a.reason); break;
                case T::Log: Log(a.text); break;
            }
        }
        if (inFlightFailed && smsOut_) ExecuteSms(smsOut_->OnSendFailed());   // carries no send of its own
    }

    // A response on the client flow to a MESSAGE of ours: the message in
    // flight's, or a delivery report's (logged, nothing more to do).
    bool OnSmsResponse(const std::string& msg, int st) {
        if (smsOut_ && smsOut_->OwnsResponse(msg)) {
            ExecuteSms(smsOut_->OnResponse(msg, st, Mono()));
            AfterSms();
            return true;
        }
        if (!imsd::sip::Header(msg, "CSeq").value_or("").ends_with("MESSAGE")) return false;
        auto it = reportCallIds_.find(std::string(imsd::sip::Header(msg, "Call-ID").value_or("")));
        if (it == reportCallIds_.end()) return false;
        if (st >= 200) {
            Log(st >= 300 ? std::format("sms: delivery report refused: {}", imsd::sip::RefusalSummary(msg)) : std::format("sms: delivery report -> {}", st));
            reportCallIds_.erase(it);
        }
        return true;
    }

    // An inbound MESSAGE (TS 24.341 5.3.2.3): answered on its own channel
    // first, then what it carried — a message to the bus and its delivery
    // report on the flow, a status report, a submit report for the message
    // in flight. A set of a concatenated message to which no segment comes
    // for SmsReassemblyMaxAge is dropped.
    static constexpr double SmsReassemblyMaxAge = 1800.0;
    void OnInboundMessage(const std::string& msg) {
        DumpRaw("imsd-message-in.raw", msg);
        // a retransmission (RFC 3261 17.2.2): the same final again, nothing else
        const std::string key = imsd::engine::RecentTransactions::Key(msg);
        if (auto again = recentMessages_.Repeat(key, Mono())) {
            Log(std::format("MESSAGE retransmitted ({}): answered again, not handled again", key));
            if (reply_) reply_(*again);
            return;
        }
        auto r = imsd::engine::OnSmsMessage(ctx_, rng_, msg, reassembler_, smsOut_ ? &*smsOut_ : nullptr, smsSubmitted_, Mono());
        recentMessages_.Remember(key, r.response, Mono());
        if (reply_) reply_(r.response);
        if (!r.reportCallId.empty()) reportCallIds_.insert(r.reportCallId);
        ExecuteSms(r.actions);
        AfterSms();
    }

    // The SC's word on a message we sent (an SMS-STATUS-REPORT), matched
    // to the message that asked for it by TP-MR and recipient, a word for
    // the whole message (StatusReportBook): delivered when its last segment
    // is, still being tried, or given up on (TS 23.040 9.2.3.15's classes, a
    // reserved value read as Service Rejected). A report that matches
    // nothing is logged. The word is posted
    // after the submission's (SmsWordOrder): held while the message is the
    // one in flight.
    void OnStatusReport(const imsd::sms::StatusReport& sr) {
        using Word = imsd::engine::StatusReportBook::Word;
        const auto o = reports_.Report(sr.mr, sr.recipient.Number(), sr.status);
        switch (o.word) {
            case Word::NoMessage: Log(std::format("sms: status report for TP-MR {} to {}: no message of ours on record", sr.mr, sr.recipient.Number())); return;
            case Word::SegmentDelivered: Log(std::format("sms {}: a segment delivered (TP-MR {}); {} still to be reported", o.id, sr.mr, o.outstanding)); return;
            case Word::Delivered: OnReportWord(o.id, imsd::engine::SmsStateDelivered, imsd::sms::StatusText(sr.status)); return;
            case Word::Pending: OnReportWord(o.id, imsd::engine::SmsStateDeliveryPending, imsd::sms::StatusText(sr.status)); return;
            case Word::Failed: OnReportWord(o.id, imsd::engine::SmsStateDeliveryFailed, imsd::sms::StatusText(sr.status)); return;
        }
    }
    void OnReportWord(const std::string& id, std::string_view state, std::string_view reason) {
        const bool inFlight = smsOut_ && smsOut_->Id() == id;
        const auto post = smsOrder_.Report(id, state, reason, inFlight);
        if (post.empty()) Log(std::format("sms {}: {}: {} — held until the submission ends", id, state, reason));
        for (const auto& w : post) PostSmsState(w.id, w.state, w.reason);
    }
    // The submission's word, the message's first (§8.4): `sent`, then the
    // report's word held meanwhile; `failed`, and the message's TP-MRs are
    // forgotten — unless the SC had reported every segment delivered, when
    // the message is `sent` and `delivered` (the last submit report lost).
    void OnSubmissionWord(const std::string& id, std::string_view state, std::string_view reason) {
        const auto e = smsOrder_.Submission(id, state, reason);
        if (e.forget) reports_.ForgetMessage(id);
        for (const auto& w : e.post) PostSmsState(w.id, w.state, w.reason);
    }

    // A received message: stored first, then the bus hears it. The id is
    // this run's token, the arrival's epoch second and a per-start sequence
    // number — the token tells runs apart where the clock cannot; a name
    // the store already holds is never replaced: the store refuses it and
    // the next number is tried, a thousand at most. A store failure is logged and the signal still goes
    // out — the message is then the listener's or nobody's, and the
    // delivery report stays an RP-ACK: the protocol's refusal (RP-ERROR
    // cause 22) is half of a mechanism whose other half, the
    // memory-available notification, imsd does not send yet (AGENTS.md §7.9).
    void PostSmsReceived(const imsd::engine::SmsReceived& m) {
        auto ev = std::make_unique<Event>();
        ev->type = Event::Type::SmsReceived;
        ev->at = NowEpoch();
        ev->sms = m;
        ev->to = ppi_;   // the subscriber it arrived for: the own number held now, not a later SIM's
        ev->simOperator = simOperator_;
        std::string why;
        StoreResult stored = StoreResult::Failed;
        for (int tries = 0; tries < 1000; tries++) {
            ev->uni = imsd::engine::ReceivedSmsId(smsRun_, ev->at, ++smsInSeq_);
            stored = StoreReceivedSms({ev->uni, ev->at, m, ppi_, simOperator_}, why);
            if (stored != StoreResult::Exists) break;
            Log(std::format("sms store: {} exists already; taking the next id", ev->uni));
        }
        Log(std::format("sms {}: from {} via {}, {}{}", ev->uni, m.from, m.sc, m.data.empty() ? std::format("{} bytes of text", m.text.size()) : std::format("{} bytes of 8-bit data", m.data.size()),
                        m.segments > 1 ? std::format(" in {} segments", m.segments) : std::string()));
        if (stored == StoreResult::Stored) {
            // a store that cannot be read back costs this line its count (the scan has logged why), never the signal or the delivery report
            const auto kept = StoredSmsCount();
            Log(kept ? std::format("sms {}: stored ({} kept until an app deletes them)", ev->uni, *kept) : std::format("sms {}: stored", ev->uni));
        } else {
            Log(std::format("sms {}: NOT stored — {}; the bus signal is its only delivery", ev->uni, stored == StoreResult::Exists ? "a thousand names taken" : why));
        }
        PostEvent(std::move(ev));
    }
    void PostSmsState(const std::string& id, std::string_view state, std::string_view reason) {
        Log(std::format("sms {}: {}: {}", id, state, reason));
        auto ev = std::make_unique<Event>();
        ev->type = Event::Type::SmsState;
        ev->uni = id; ev->state = std::string(state); ev->reason = std::string(reason);
        PostEvent(std::move(ev));
    }

    void DispatchRequest(const std::string& msg) {
        std::string callid(imsd::sip::Header(msg, "Call-ID").value_or(""));
        std::size_t sp = msg.find(' ');
        std::string method = msg.substr(0, sp == std::string::npos ? 0 : sp);
        if (call_ && callid == call_->CallId()) {
            callReply_ = reply_;   // freshest channel for this dialog
            Execute(call_->OnRequest(msg));
            MaybeDropCall();
            return;
        }
        // ACK is never answered — e.g. the caller ACKing the 486/487 of a
        // call machine we already dropped
        if (method == "ACK") return;
        // MESSAGE: a short message, a status report or a submit report
        // over IP (§7.9), or a page-mode text — the engine says what it
        // was and what to answer
        if (method == "MESSAGE") {
            OnInboundMessage(msg);
            return;
        }
        // reg-event NOTIFY: log the S-CSCF's reginfo (every binding it holds
        // for the implicit set, feature tags as stored), then 200 it below.
        if (method == "NOTIFY") {
            std::string_view body = imsd::sip::Body(msg);
            if (auto ev = imsd::sip::Header(msg, "Event"); ev && ev->starts_with("reg")) {
                Log(std::format("reg-event NOTIFY ({} bytes):\n{}", body.size(), body));
                if (reply_) reply_(imsd::msg::BuildResponse200(ctx_, msg));
                OnRegEventNotify(msg, body);
                return;
            }
            if (reply_) reply_(imsd::msg::BuildResponse200(ctx_, msg));
            return;
        }
        if (method == "INVITE") {
            OnIncomingInvite(msg);
            return;
        }
        if (reply_)
            reply_(imsd::msg::BuildResponse200(ctx_, msg));  // unsolicited (OPTIONS etc.)
    }

    // An out-of-dialog INVITE: a terminating (incoming) call.
    void OnIncomingInvite(const std::string& msg) {
        if (call_) {
            Log("incoming INVITE while a call exists: 486");
            if (reply_) reply_(imsd::msg::BuildInviteResponse(ctx_, msg, 486, "Busy Here", rng_.Token(10)));
            return;
        }
        std::string uni = std::format("ims-call-{}", ++callSeq_);
        DumpRaw("imsd-invite-in.raw", msg);
        call_.emplace(ctx_, rng_, uni, imsd::engine::IncomingInvite{msg}, rtpPort_, codecs_);
        callReply_ = reply_;
        Log(std::format("incoming call {} from {}", uni, call_->Number()));
        // Validate the offer BEFORE the UI hears of the call. A refused
        // INVITE (488: nothing we can play) is answered and dropped without
        // ever announcing it — announcing first produced a 24 ms
        // added/terminated/deleted burst that left Plasma Dialer stuck as a
        // lock-screen overlay with no call to show (field report 2026-09-01).
        // The journal keeps the record: caller and reason are logged above
        // and by the engine's teardown line.
        auto actions = call_->OnInvite();
        if (call_->Terminated()) {
            Execute(actions, /*announce=*/false);
            MaybeDropCall();
            return;
        }
        CallInfo info{uni, call_->Number(), "incoming", "incoming", NowEpoch(), 0,
                      "incoming"};
        PostAdded(info);
        Execute(actions);
        MaybeDropCall();
    }

    // ---- action execution -------------------------------------------------
    // Returns false if a client-flow send failed (used to fail a dial's INVITE).
    // `announce` false suppresses the D-Bus state/deleted events — for a call
    // that was never announced (refused before ringing), so the bus never
    // sees a call it cannot show.
    bool Execute(const std::vector<imsd::engine::Action>& actions, bool announce = true) {
        using T = imsd::engine::Action::Type;
        bool sendOk = true;
        for (const auto& a : actions) {
            switch (a.type) {
                case T::SendClient:
                    // the outgoing INVITE is the one request a field log could
                    // never show (DUMP_SIP dumped inbound messages only)
                    if (a.text.starts_with("INVITE ")) DumpRaw("imsd-invite-out.raw", a.text);
                    if (!sip_.Send(a.text)) { sendOk = false; Log("client send failed"); }
                    break;
                case T::SendResponse:
                    if (callReply_) callReply_(a.text);
                    else if (reply_) reply_(a.text);
                    break;
                case T::StartMedia:
                    if (!StartMedia(a.media) && managed_) {
                        Execute(call_->OnMediaExit(1));
                        return false;
                    }
                    break;
                case T::StopMedia: StopMedia(); break;
                case T::SendDtmf: SendDtmfToMedia(a.text); break;
                case T::State:
                    if (announce) PostState(call_->Uni(), a.state, a.reason);
                    break;
                case T::Deleted:
                    if (announce) PostDeleted(call_->Uni());
                    dropCall_ = true;
                    break;
                case T::SetDeadline: deadline_ = Mono() + a.seconds; break;
                case T::Log: Log(a.text); break;
            }
        }
        return sendOk;
    }

    void MaybeDropCall() {
        if (!dropCall_) return;
        call_.reset(); callReply_ = nullptr; dropCall_ = false;
        if (closeFlowWhenIdle_) {
            closeFlowWhenIdle_ = false;
            Log("the call is over: closing the flow of the binding the network terminated under it");
            sip_.Close();
        }
    }

    bool StartMedia(const imsd::engine::MediaLeg& leg) {
        if (!leg.Valid() || (managed_ && (leg.payloadType > 127 ||
            (leg.codec != "AMR" && leg.codec != "AMR-WB" && leg.codec != "PCMA" && leg.codec != "PCMU")))) {
            if (rtpPolicy_) std::println(std::cerr, "imsd: invalid media answer");
            Log("SDP answer missing media endpoint; no media leg");
            return false;
        }
        Log(std::format("media {} pt={} octet={} -> [{}]:{}, telephone-event pt {}{}", leg.codec, leg.payloadType, leg.octetAlign, leg.remoteIp, leg.remotePort,
                        leg.dtmfPt ? std::to_string(*leg.dtmfPt) : std::string("none"),
                        leg.dtmfRxPt && leg.dtmfRxPt != leg.dtmfPt ? std::format(" (theirs {})", *leg.dtmfRxPt) : std::string()));
        if (managed_ && mediaPid_ > 0) return false;
        auto output = std::format("{}/dialer_{}", outDir_, call_ ? call_->Uni() : std::string("x"));
        auto launch = backend_.PrepareMedia(leg, mediaBin_, local_, rtpPort_, output, quit_);
        if (!launch) return false;
        auto& argv = launch->argv;
        AudioSession session;
        if (geteuid() == 0) {
            session = ResolveAudioSession();
            Log(AudioSessionLine(session) + (session.name.empty() ? "; this call has no audio" : ""));
        }
        // the control pipe: imsd-media reads `dtmf <tones>` lines on its
        // stdin (§7.6); our end closes with the leg, no other child inherits
        // it, and it never blocks the engine thread — a leg that stopped
        // reading fails the write (EAGAIN once the pipe is full) instead
        int ctl[2] = {-1, -1};
        if (pipe(ctl) != 0) {
            Log(std::format("media control pipe: {}; this call has no DTMF", std::strerror(errno)));
        } else {
            fcntl(ctl[0], F_SETFD, FD_CLOEXEC);
            fcntl(ctl[1], F_SETFD, FD_CLOEXEC);
            fcntl(ctl[1], F_SETFL, O_NONBLOCK);
        }
        pid_t parent = getpid();
        pid_t pid = fork();
        if (pid == 0) {
            if (launch->socket >= 0 && (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent ||
                             fcntl(launch->socket, F_SETFD, 0) < 0)) _exit(127);
            if (launch->policy >= 0 && fcntl(launch->policy, F_SETFD, 0) < 0) _exit(127);
            if (ctl[0] >= 0) dup2(ctl[0], STDIN_FILENO);   // dup2 clears the close-on-exec
            if (geteuid() == 0) {
                // no session is said with an empty value: imsd-media reads a
                // missing variable as a caller older than 0.3.10
                setenv("AUDIO_USER", session.name.c_str(), 1);
            }
            setenv("MIC", EnvOr("MIC", "1").c_str(), 1);
            setenv("PLAY", EnvOr("PLAY", "1").c_str(), 1);
            setenv("GAIN", EnvOr("GAIN", managed_ ? "1.0" : "10").c_str(), 1);
            setenv("PLAY_GAIN", EnvOr("PLAY_GAIN", "1.0").c_str(), 1);
            setenv("AMR_MODE", EnvOr("AMR_MODE", "2").c_str(), 1);
            setenv("DTX", EnvOr("DTX", "0").c_str(), 1);
            setenv("OCTET_ALIGN", leg.octetAlign ? "1" : "0", 1);
            setenv("CODEC", leg.codec.c_str(), 1);
            setenv("DTMF_PT", leg.dtmfPt ? std::to_string(*leg.dtmfPt).c_str() : "", 1);
            setenv("DTMF_RX_PT", leg.dtmfRxPt ? std::to_string(*leg.dtmfRxPt).c_str() : "", 1);
            std::vector<char*> c;
            for (auto& s : argv) c.push_back(const_cast<char*>(s.c_str()));
            c.push_back(nullptr);
            execvp(c[0], c.data());
            _exit(127);
        }
        if (pid < 0 && managed_) backend_.CloseMedia();
        if (ctl[0] >= 0) close(ctl[0]);
        if (pid < 0 && ctl[1] >= 0) { close(ctl[1]); ctl[1] = -1; }
        mediaPid_ = pid;
        mediaCtl_ = ctl[1];
        return pid > 0;
    }

    // The engine's SendDtmf action: one `dtmf <tones>` line down the
    // control pipe, whole or not at all — a write of at most PIPE_BUF bytes
    // to a pipe is atomic, and the engine's DtmfMaxTones keeps the line
    // under it (a longer line is refused here too, never half-written to
    // be joined with the next). The leg may have died since the action was
    // decided (its exit is reaped on this thread, after the actions ran):
    // then the write fails with EPIPE — SIGPIPE is ignored in main() — and
    // the tones are lost with the call, which the reap ends.
    void SendDtmfToMedia(const std::string& tones) {
        if (mediaCtl_ < 0) { Log(std::format("DTMF '{}' not sent: no control pipe to the media leg", tones)); return; }
        const std::string line = std::format("dtmf {}\n", tones);
        if (line.size() > PIPE_BUF) { Log(std::format("DTMF of {} tones not sent: longer than the control pipe's atomic write", tones.size())); return; }
        const ssize_t n = write(mediaCtl_, line.data(), line.size());
        if (n != static_cast<ssize_t>(line.size())) Log(std::format("DTMF '{}' not sent: {}", tones, n < 0 ? std::strerror(errno) : "short write to the media leg"));
    }

    void CloseMediaCtl() {
        if (mediaCtl_ >= 0) close(mediaCtl_);
        mediaCtl_ = -1;
    }

    void StopMedia() {
        CloseMediaCtl();
        if (mediaPid_ <= 0) return;
        kill(mediaPid_, SIGTERM);
        for (int i = 0; i < 100; i++) {
            pid_t done = waitpid(mediaPid_, nullptr, WNOHANG);
            if (done == mediaPid_ || (done < 0 && errno == ECHILD)) {
                mediaPid_ = -1;
                backend_.CloseMedia();
                return;
            }
            usleep(100000);
        }
        kill(mediaPid_, SIGKILL);
        while (waitpid(mediaPid_, nullptr, 0) < 0 && errno == EINTR) {}
        mediaPid_ = -1;
        backend_.CloseMedia();
    }

    void ReapMedia() {
        if (!call_ || mediaPid_ <= 0) return;
        if (call_->State() != imsd::engine::CallState::Active) return;
        int status = 0;
        pid_t r = waitpid(mediaPid_, &status, WNOHANG);
        if (r == 0 || (r < 0 && errno == EINTR)) return;
        int code = r > 0 && WIFEXITED(status) ? WEXITSTATUS(status) : -1;
        backend_.CloseMedia();
        mediaPid_ = -1;  // reaped; don't re-terminate
        CloseMediaCtl();
        Execute(call_->OnMediaExit(code));
        MaybeDropCall();
    }

    // ---- events -----------------------------------------------------------
    void CheckVoiceFlow() {
        if (provideVoice_ && voiceUntil_.load() && (!sip_.Alive() || !VoiceAvailable())) {
            voiceUntil_.store(0);
            g_idle_add([](gpointer) -> gboolean {
                if (ModemProvider) ModemProvider->Changed();
                return G_SOURCE_REMOVE;
            }, nullptr);
        }
    }
    void EmitStatus(bool registrationSignal) {
        if (provideVoice_) voiceUntil_.store(registered_ && sip_.Alive() ? grantUntil_ : 0);
        auto ev = std::make_unique<Event>();
        ev->type = registrationSignal ? Event::Type::Registration : Event::Type::Status;
        ev->status = StatusSnapshot{registered_, local_, pcscf_, ppi_, reg_.expiry, reg_.cseq, smsc_, simOperator_};
        PostEvent(std::move(ev));
    }
    void PostAdded(const CallInfo& info) {
        auto ev = std::make_unique<Event>(); ev->type = Event::Type::Added; ev->info = info;
        PostEvent(std::move(ev));
    }
    void PostState(const std::string& uni, const std::string& state, const std::string& reason) {
        auto ev = std::make_unique<Event>(); ev->type = Event::Type::State;
        ev->uni = uni; ev->state = state; ev->reason = reason;
        PostEvent(std::move(ev));
    }
    void PostDeleted(const std::string& uni) {
        auto ev = std::make_unique<Event>(); ev->type = Event::Type::Deleted; ev->uni = uni;
        PostEvent(std::move(ev));
    }
};

Engine* TheEngine = nullptr;

// ================= GDBus ===================================================
constexpr const char* IntrospectionXml = R"xml(
<node>
  <interface name="net.catcrafts.IMS1">
    <method name="Dial">
      <arg type="s" name="number" direction="in"/>
      <arg type="s" name="callUni" direction="out"/>
    </method>
    <method name="HangUp"><arg type="s" name="callUni" direction="in"/></method>
    <method name="Accept"><arg type="s" name="callUni" direction="in"/></method>
    <method name="SendDtmf">
      <arg type="s" name="callUni" direction="in"/>
      <arg type="s" name="tones" direction="in"/>
    </method>
    <method name="GetCalls"><arg type="aa{sv}" name="calls" direction="out"/></method>
    <method name="GetStatus"><arg type="a{sv}" name="status" direction="out"/></method>
    <signal name="CallAdded"><arg type="s" name="callUni"/><arg type="a{sv}" name="info"/></signal>
    <signal name="CallStateChanged">
      <arg type="s" name="callUni"/><arg type="s" name="state"/><arg type="s" name="reason"/>
    </signal>
    <signal name="CallDeleted"><arg type="s" name="callUni"/></signal>
    <signal name="RegistrationChanged"><arg type="b" name="registered"/></signal>
  </interface>
  <interface name="net.catcrafts.IMS1.Messaging">
    <method name="Send">
      <arg type="s" name="number" direction="in"/>
      <arg type="s" name="text" direction="in"/>
      <arg type="a{sv}" name="options" direction="in"/>
      <arg type="s" name="id" direction="out"/>
    </method>
    <method name="GetStatus"><arg type="a{sv}" name="status" direction="out"/></method>
    <method name="List"><arg type="a(sa{sv})" name="messages" direction="out"/></method>
    <method name="Delete"><arg type="s" name="id" direction="in"/></method>
    <method name="Subscribe"/>
    <signal name="Received"><arg type="s" name="id"/><arg type="a{sv}" name="message"/></signal>
    <signal name="StateChanged">
      <arg type="s" name="id"/><arg type="s" name="state"/><arg type="s" name="reason"/>
    </signal>
  </interface>
</node>)xml";

void HandleMethodCall(GDBusConnection*, const gchar*, const gchar*, const gchar*, const gchar* method, GVariant* params, GDBusMethodInvocation* inv, gpointer) {
    std::string_view m = method;
    if (m == "Dial") {
        const gchar* number = nullptr;
        g_variant_get(params, "(&s)", &number);
        std::string uni = TheEngine->Dial(number ? number : "");
        g_dbus_method_invocation_return_value(inv, g_variant_new("(s)", uni.c_str()));
        return;
    }
    if (m == "HangUp") {
        const gchar* uni = nullptr;
        g_variant_get(params, "(&s)", &uni);
        TheEngine->HangUp(uni ? uni : "");
        g_dbus_method_invocation_return_value(inv, nullptr);
        return;
    }
    if (m == "Accept") {
        const gchar* uni = nullptr;
        g_variant_get(params, "(&s)", &uni);
        TheEngine->Accept(uni ? uni : "");
        g_dbus_method_invocation_return_value(inv, nullptr);
        return;
    }
    if (m == "SendDtmf") {
        const gchar* uni = nullptr;
        const gchar* tones = nullptr;
        g_variant_get(params, "(&s&s)", &uni, &tones);
        TheEngine->SendDtmf(uni ? uni : "", tones ? tones : "");
        g_dbus_method_invocation_return_value(inv, nullptr);
        return;
    }
    if (m == "GetCalls") {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("aa{sv}"));
        for (auto& [uni, info] : Calls)
            g_variant_builder_add_value(&b, CallVariant(info));
        g_dbus_method_invocation_return_value(inv, g_variant_new("(aa{sv})", &b));
        return;
    }
    if (m == "GetStatus") {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
        g_variant_builder_add(&b, "{sv}", "registered", g_variant_new_boolean(StatusSnap.registered));
        g_variant_builder_add(&b, "{sv}", "local", g_variant_new_string(StatusSnap.local.c_str()));
        g_variant_builder_add(&b, "{sv}", "pcscf", g_variant_new_string(StatusSnap.pcscf.c_str()));
        g_variant_builder_add(&b, "{sv}", "expiry", g_variant_new_int64(StatusSnap.expiry));
        g_variant_builder_add(&b, "{sv}", "cseq", g_variant_new_int64(StatusSnap.cseq));
        g_variant_builder_add(&b, "{sv}", "ppi", g_variant_new_string(StatusSnap.ppi.c_str()));
        g_dbus_method_invocation_return_value(inv, g_variant_new("(a{sv})", &b));
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", "no such method");
}

// net.catcrafts.IMS1.Messaging (§8.4): Send is gated by the Messaging
// action; GetStatus is a read.
void HandleMessagingMethod(GDBusConnection* conn, const gchar*, const gchar*, const gchar*, const gchar* method, GVariant* params, GDBusMethodInvocation* inv, gpointer) {
    std::string_view m = method;
    if (m == "Send") {
        const gchar* number = nullptr;
        const gchar* text = nullptr;
        GVariant* options = nullptr;
        g_variant_get(params, "(&s&s@a{sv})", &number, &text, &options);
        gboolean statusReport = FALSE;
        if (options) { g_variant_lookup(options, "status-report", "b", &statusReport); g_variant_unref(options); }
        if (!TheEngine->SmsEnabled()) {
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.NotSupported", "SMS over IP is off (SMS_OVER_IMS=1 in /etc/imsd.env enables it)");
            return;
        }
        std::string id = TheEngine->SendSms(number ? number : "", text ? text : "", statusReport == TRUE);
        SendOrigins[id] = g_dbus_method_invocation_get_sender(inv);
        g_dbus_method_invocation_return_value(inv, g_variant_new("(s)", id.c_str()));
        return;
    }
    if (m == "Subscribe") {
        SubscribeMessaging(conn, g_dbus_method_invocation_get_sender(inv));
        g_dbus_method_invocation_return_value(inv, nullptr);
        return;
    }
    if (m == "GetStatus") {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a{sv}"));
        // the configuration, not the registration snapshot: an asker before
        // the first registration (a script at login, an app at start) reads
        // the truth
        g_variant_builder_add(&b, "{sv}", "enabled", g_variant_new_boolean(TheEngine->SmsEnabled() ? TRUE : FALSE));
        g_variant_builder_add(&b, "{sv}", "smsc", g_variant_new_string(StatusSnap.smsc.c_str()));
        g_variant_builder_add(&b, "{sv}", "ppi", g_variant_new_take_string(g_utf8_make_valid(StatusSnap.ppi.c_str(), -1)));   // from a header, as `to`
        g_variant_builder_add(&b, "{sv}", "operator", g_variant_new_string(StatusSnap.simOperator.c_str()));
        g_variant_builder_add(&b, "{sv}", "registered", g_variant_new_boolean(StatusSnap.registered ? TRUE : FALSE));
        g_variant_builder_add(&b, "{sv}", "subscribers", g_variant_new_uint32(static_cast<guint32>(Subscribers.size())));
        g_dbus_method_invocation_return_value(inv, g_variant_new("(a{sv})", &b));
        return;
    }
    if (m == "List") {
        const StoreRead store = LoadStoredSms();
        if (store.fault) {
            // not a shorter list: a consumer takes a record List leaves out for one it may forget
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.IOError", store.fault.Reason().c_str());
            return;
        }
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("a(sa{sv})"));
        for (const auto& r : store.records) g_variant_builder_add(&b, "(s@a{sv})", r.id.c_str(), SmsVariant(r.sms, r.receivedAt, r.to, r.simOperator));
        g_dbus_method_invocation_return_value(inv, g_variant_new("(a(sa{sv}))", &b));
        return;
    }
    if (m == "Delete") {
        const gchar* id = nullptr;
        g_variant_get(params, "(&s)", &id);
        const std::string_view sid = id ? id : "";
        if (!ValidSmsId(sid)) {
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.InvalidArgs", "not a message id");
            return;
        }
        std::error_code ec;
        const bool removed = std::filesystem::remove(SmsRecordPath(sid), ec);
        if (ec) {
            // the removal failed: nothing says the record is gone
            Log(std::format("sms {}: not deleted from the store: {}", sid, ec.message()));
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.IOError", ec.message().c_str());
            return;
        }
        if (!removed) {
            g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.FileNotFound", "no such message");
            return;
        }
        // the record only: a `<id>.msg.tmp` beside it is left alone — the
        // writer unlinks its own, and the engine's next start removes a crash's
        // leftover (SweepSmsStore)
        Log(std::format("sms {}: deleted from the store", sid));
        g_dbus_method_invocation_return_value(inv, nullptr);
        return;
    }
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.UnknownMethod", "no such method");
}

bool IsRead(std::string_view method) { return method == "GetStatus" || method == "GetCalls"; }
bool IsMessagingRead(std::string_view method) { return method == "GetStatus"; }
constexpr char ErrAccessDenied[] = "org.freedesktop.DBus.Error.AccessDenied";
const GDBusInterfaceVTable Vtable = { imsd::bus::Gated<HandleMethodCall, IsRead, ErrAccessDenied, Log>, nullptr, nullptr, {} };
const GDBusInterfaceVTable MessagingVtable = { imsd::bus::Gated<HandleMessagingMethod, IsMessagingRead, ErrAccessDenied, Log, imsd::bus::MessagingAction>, nullptr, nullptr, {} };

void OnBusAcquired(GDBusConnection* conn, const gchar*, gpointer) {
    DbusConn = conn;
    g_dbus_connection_signal_subscribe(conn, "org.freedesktop.login1", "org.freedesktop.login1.Manager", "PrepareForSleep",
                                       "/org/freedesktop/login1", nullptr, G_DBUS_SIGNAL_FLAGS_NONE, OnPrepareForSleep, nullptr, nullptr);
    // the engine began before the bus was there: what it has asked for by now
    HoldSleepOff(CallLock, CallLock.want);
    HoldSleepOff(WorkLock, WorkLock.want);
    GError* err = nullptr;
    GDBusNodeInfo* node = g_dbus_node_info_new_for_xml(IntrospectionXml, &err);
    if (!node) { Log(std::format("introspection XML: {}", err ? err->message : "?")); if (err) g_error_free(err); return; }
    for (GDBusInterfaceInfo** i = node->interfaces; *i; i++) {
        const GDBusInterfaceVTable* vt = std::string_view((*i)->name) == MessagingIface ? &MessagingVtable : &Vtable;
        if (!g_dbus_connection_register_object(conn, ObjPath, *i, vt, nullptr, nullptr, &err)) {
            Log(std::format("{} not registered at {}: {}", (*i)->name, ObjPath, err ? err->message : "?"));
            if (err) { g_error_free(err); err = nullptr; }
        }
    }
    g_dbus_node_info_unref(node);
    Log(std::format("object registered at {}", ObjPath));
}

static_assert(std::atomic<bool>::is_always_lock_free);
std::atomic<bool> PendingStop{false};

gboolean OnTerm(gpointer loop) {
    PendingStop.store(true);
    Log("SIGTERM — stopping engine (SA kept)");
    ModemProvider.reset();
    if (TheEngine) TheEngine->Stop();
    g_timeout_add_seconds(2, [](gpointer l) -> gboolean {
        g_main_loop_quit(static_cast<GMainLoop*>(l)); return G_SOURCE_REMOVE; }, loop);
    return G_SOURCE_REMOVE;
}

// Bearer activation runs before the GLib main loop. Remember termination
// even while a bounded ModemManager operation is in flight.
void RequestStop(int) {
    PendingStop.store(true);
    imsd::mm::DiscoveryWake::Notify();
}

int RunDaemon(bool session, imsd::Backend& backend, bool waitReady = false) {
    auto* bearer = backend.Managed();
    // The bring-up found nothing to do (IMSD_IDLE= in /run/imsd.env — the
    // script's arms: no SIM, a refused ims PDN): say so and
    // leave cleanly. The service leaves a clean exit alone, so the
    // unit stays inactive until the next boot or a manual start.
    if (std::string idle = EnvOr("IMSD_IDLE", ""); !bearer && !idle.empty()) {
        Log(std::format("idle: {} — nothing to do; systemctl start imsd when that changes",
                        idle == "no-sim" ? "no SIM" : idle == "no-ims-pdn" ? "no ims PDN from the network" : idle));
        return 0;
    }

    std::string dev = backend.Interface();
    std::string local = bearer ? bearer->Address() : EnvOr("LOCAL", "");
    if (bearer && (!OnLink(dev, local) || bearer->Servers().empty() || !bearer->Healthy())) return 1;
    if (local.empty()) {
        if (auto l = DetectLocal(dev)) local = *l;
    }
    if (local.empty() && !session) {
        std::println(std::cerr, "imsd: no global IPv6 on {} — is the ims PDN up?", dev);
        return 1;
    }
    local = imsd::util::CanonicalAddr(local);
    std::string freshPcscf = bearer ? bearer->Servers().front() : FreshPcscfFromEnv();
    Log(std::format("LOCAL={} P-CSCF=[{}]:{}", local, freshPcscf.empty() ? "(none)" : freshPcscf, EnvOr("PCSCF_PORT", "5060")));
    // The daemon's own dead end, decided here, before the bus name, so the
    // exit is clean and the unit stays inactive (§7.3): nothing to register
    // to — no PCSCF=, nothing discovered — and no registration of its own to
    // resume (SaPeer finds no pair, or the holds' write-off for this PDN and
    // boot says it cannot). The script decides the dead ends only it can see
    // (no SIM, a refused ims PDN). A discovery that failed is no dead end:
    // exit 1, and the unit's restart runs it again.
    if (!session && freshPcscf.empty()) {
        auto policy = RunCapture({"ip", "xfrm", "policy"});
        auto holds = LoadHolds(local);
        auto peer = imsd::ipsec::SaPeer(policy.out);
        const bool writtenOff = holds && holds->oldGone;
        if (!peer || writtenOff) {
            // a pair the holds wrote off before this start is nothing to
            // resume: taken out of the kernel here, as the no-target bring-up
            // takes a dead pair out (§7.2 step 1), so no start of this boot
            // finds it — the holds keep the write-off
            if (peer && writtenOff) RemoveDeadPair(local);
            if (DiscoveryFailed()) { Log(std::format("{} — exiting for systemd restart", NoPcscfDiscoveryFailed)); return 1; }
            Log(std::format("idle: {} — nothing to do; systemctl start imsd when that changes", NoPcscfIdleText)); return 0;
        }
    }
    if (!session) LogAudioSession();
    imsd::bus::AuthorizeCalls = !session;

    const bool provideVoice = !session && EnvOr("MM_IMS_PROVIDER", bearer ? "1" : "0") == "1";
    Engine engine(backend, provideVoice);
    engine.SetLocal(local);
    engine.SetDevMode(session);
    TheEngine = &engine;

    MainLoop = g_main_loop_new(nullptr, FALSE);
    if (provideVoice) {
        ModemProvider = std::make_shared<Provider>(engine, Calls,
            bearer ? bearer->ModemPath() : EnvOr("MM_MODEM_PATH", ""),
            bearer ? bearer->ManagerOwner() : "", [] {
                std::println(std::cerr, "imsd: ModemManager IMS provider unavailable");
                BackendLoss = Loss::Provider;
                FatalExit = true;
                TheEngine->Stop();
                g_main_loop_quit(MainLoop);
            });
    }
    guint owner = g_bus_own_name(
        session ? G_BUS_TYPE_SESSION : G_BUS_TYPE_SYSTEM, BusName,
        G_BUS_NAME_OWNER_FLAGS_NONE, OnBusAcquired,
        [](GDBusConnection* bus, const gchar* name, gpointer) {
            Log(std::format("owning {}", name));
            if (ModemProvider) ModemProvider->Start(bus);
        },
        [](GDBusConnection*, const gchar* name, gpointer lp) {
            Log(std::format("lost {} — exiting", name));
            BackendLoss = Loss::Bus;
            g_main_loop_quit(static_cast<GMainLoop*>(lp));
        },
        MainLoop, nullptr);

    g_unix_signal_add(SIGTERM, OnTerm, MainLoop);
    g_unix_signal_add(SIGINT, OnTerm, MainLoop);

    // Monitor the original owner, bearer, handoff and link off the bus
    // thread. No GDBus round trip should stall call control or the SIP loop.
    std::jthread monitor;
    if (bearer) {
        monitor = std::jthread([bearer, dev, &backend](std::stop_token stop) {
            auto onLink = [bearer, &dev] { return OnLink(dev, bearer->Address()); };
            while (!stop.stop_requested()) {
                for (int i = 0; i < 20 && !stop.stop_requested(); ++i)
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                if (stop.stop_requested()) break;
                double due = backend.AddressRenewal();
                bool renewing = due > 0 && Boot() >= due;
                if (renewing) PostWork(true);
                bool healthy = bearer->Maintain(stop, onLink);
                if (renewing) PostWork(false);
                if (stop.stop_requested()) break;
                if (!healthy) {
                    g_idle_add([](gpointer) -> gboolean {
                        std::println(std::cerr, "imsd: IMS bearer or link lost");
                        BackendLoss = Loss::Monitor;
                        FatalExit = true;
                        g_main_loop_quit(MainLoop);
                        return G_SOURCE_REMOVE;
                    }, nullptr);
                    break;
                }
            }
        });
    }

    // Run the engine on a pthread with an explicit 8 MiB stack: musl's default
    // thread stack is only 128 KiB, and the registration paths hold 64 KiB SIP
    // recv buffers on the stack (a std::thread here segfaults on entry). The
    // registration is bus-independent, so start it immediately.
    pthread_t engineTid{};
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr, 8 * 1024 * 1024);
    bool started = !PendingStop && pthread_create(&engineTid, &attr, [](void*) -> void* {
        TheEngine->Run();
        return nullptr;
    }, nullptr) == 0;
    pthread_attr_destroy(&attr);
    if (started) {
        Log(std::format("starting on the {} bus", session ? "session" : "system"));
        g_main_loop_run(MainLoop);
        if (bearer) {
            // GLib no longer dispatches termination signals during teardown.
            signal(SIGTERM, RequestStop);
            signal(SIGINT, RequestStop);
        }
        engine.Stop();
    }
    ModemProvider.reset();
    monitor.request_stop();
    if (started) pthread_join(engineTid, nullptr);
    if (monitor.joinable()) monitor.join();
    bool clean = engine.ReleasePdn();
    g_bus_unown_name(owner);
    g_main_loop_unref(MainLoop);
    if (bearer && started && clean && PendingStop.load()) return 0;
    if (bearer && started && clean && engine.MayRecover(waitReady, PendingStop.load()) &&
        bearer->Interrupted(BackendLoss))
        return imsd::mm::Rediscover;
    return FatalExit || !started || !clean ? 1 : 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string_view mode = argc > 1 ? argv[1] : "";
    if (argc == 2 && mode == "--version") {
        std::println("imsd {}", Version);
        return 0;
    }
    const bool service = argc == 2 && mode == "--service";
    std::string backend = EnvOr("IMSD_BACKEND", service ? "auto" : "qmi");
    std::string modem;
    if (service) {
        if (geteuid() != 0) return 2;
        unsetenv("G_DBUS_DEBUG");
        if (backend == "auto") {
            std::println(std::cerr, "imsd: waiting for a supported modem");
            try {
                imsd::mm::DiscoveryWake wake;
                auto selected = imsd::mm::DetectBackend(wake.Get());
                backend = selected.backend == imsd::mm::Backend::MediaTek ? "mtk-soc" : "qmi";
                modem = std::move(selected.modem);
            } catch (const std::runtime_error&) {
                std::println(std::cerr, "imsd: modem discovery unavailable");
                return imsd::mm::Rediscover;
            }
        }
    }
    NativePdn = imsd::mtk_soc::Backend(backend);
    const bool session = mode == "--session";
    const bool transport = mode == "--check-transport";
    const bool check = mode == "--check-bearer";
    const bool gen93 = mode == "--gen93";
    const bool waitReady = mode == "--wait-ready" || (service && NativePdn);
    const auto autoAttach = EnvOr("MT6293_AUTO_ATTACH", "0");
    const bool probe = mode == "--check-usim";
    // GDBus message tracing would expose USIM challenges and session keys.
    if (!service && (NativePdn || probe)) unsetenv("G_DBUS_DEBUG");
    if (argc > 2 || (!NativePdn && backend != "qmi") ||
        (argc == 2 && !(service || probe || (NativePdn ? transport || check || gen93 || waitReady : session)))) {
        std::println(std::cerr, "imsd: invalid backend or option");
        return 2;
    }
    if (NativePdn && autoAttach != "0" && (autoAttach != "1" || !waitReady)) {
        std::println(std::cerr, "imsd: MT6293_AUTO_ATTACH requires 0 or --wait-ready with 1");
        return 2;
    }
    if (NativePdn && EnvOr("MT6293_RTP_POLICY", "0") != "0" && EnvOr("MT6293_RTP_POLICY", "0") != "1") {
        std::println(std::cerr, "imsd: invalid MT6293_RTP_POLICY");
        return 2;
    }
    if (EnvOr("MM_IMS_PROVIDER", "0") != "0" && EnvOr("MM_IMS_PROVIDER", "0") != "1") {
        std::println(std::cerr, "imsd: invalid MM_IMS_PROVIDER");
        return 2;
    }
    if (!imsd::PipeWireTargets::Environment().Valid()) {
        std::println(std::cerr, "imsd: invalid PipeWire node or remote name");
        return 2;
    }
    if (argv[0]) {
        std::string p = argv[0];
        auto slash = p.find_last_of('/');
        if (slash != std::string::npos) SelfDir = p.substr(0, slash);
    }
    if (!session && geteuid() != 0) {
        std::println(std::cerr, "imsd: must run as root");
        return 1;
    }
    // A closed media control pipe must return EPIPE to the engine.
    signal(SIGPIPE, SIG_IGN);
    if (probe) return imsd::mtk_soc::Card{}.Probe() ? 0 : 1;
    if (service && !NativePdn) {
        // Only QMI needs the legacy PDN setup. Keep the service PID across
        // both execs and pass the selected object instead of looking up "any".
        std::println(std::cerr, "imsd: starting QMI setup");
        execl("/usr/libexec/ims-pdn-up.sh", "ims-pdn-up.sh", "--service", modem.c_str(), nullptr);
        std::println(std::cerr, "imsd: QMI setup unavailable");
        return 2;
    }
    if (!NativePdn) {
        imsd::qcom::Backend qmi;
        return RunDaemon(session, qmi);
    }

    // QMI exits 1 on transient bring-up errors. Never retry a failed
    // MediaTek activation or incomplete cleanup through that path.
    const int failure = service ? 78 : 1;
    signal(SIGTERM, RequestStop);
    signal(SIGINT, RequestStop);
    umask(0077);
    try {
        imsd::mtk_soc::Session pdn([] { return PendingStop.load(); });
        if (waitReady) {
            imsd::mm::DiscoveryWake wake;
            std::println(std::cerr, "imsd: waiting for MT6293 IMS prerequisites");
            pdn.Start(false, false, wake.Get(), autoAttach == "1");
        } else pdn.Start(gen93 || transport, transport);
        if (!transport) std::println(std::cerr, "imsd: MT6293 IMS bearer ready");
        int rc = (check || transport) ? 0 : RunDaemon(false, pdn, waitReady);
        auto release = pdn.Release(rc == imsd::mm::Rediscover);
        if (release == imsd::mm::Release::Incomplete) {
            std::println(std::cerr, "imsd: IMS bearer cleanup incomplete");
            return failure;
        }
        if (check) pdn.VerifyIdle();
        if (release == imsd::mm::Release::Vanished)
            std::println(std::cerr, "imsd: original MT6293 IMS bearer unreachable");
        else if (!transport) std::println(std::cerr, "imsd: MT6293 IMS bearer released");
        if (rc == imsd::mm::Rediscover) {
            if (PendingStop.load()) return 0;
            std::println(std::cerr, "imsd: MT6293 IMS rediscovery requested");
        }
        return rc == 1 ? failure : rc;
    } catch (const imsd::mm::DiscoveryStopped&) {
        return 0;
    } catch (const std::exception&) {
        // Never forward subscriber data or unfiltered modem errors.
        std::println(std::cerr, "imsd: MT6293 IMS session failed");
        return failure;
    }
}
