<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts® -->

# imsd

Userspace IMS/VoLTE daemon for mainline Linux phones.

imsd implements the IMS client in userspace and carries call audio over
PipeWire. With the optional ModemManager provider, mobile dialers can
place and receive VoLTE calls through the usual ModemManager interfaces.

For reliable call progress, imsd recognizes `100rel` in a list or on a
separate SIP `Require` line. It acknowledges reliable provisional
responses with PRACK and supports reliable ringing on incoming calls.

Community members verified calls on the following upstream builds.

| Device | OS | Carrier |
|---|---|---|
| The Fairphone (Gen. 6) | Nura, Linux 7.1.2 | KPN NL |
| The Fairphone (Gen. 6) | Nura, Linux 7.1.2 | Telekom Deutschland GER |
| The Fairphone (Gen. 6) | Nura, Linux 7.1.2 | Phonero |
| The Fairphone (Gen. 6) | Nura, Linux 7.1.2 | Telia Norge |
| The Fairphone (Gen. 6) | Nura, Linux 7.2.0 | o2-uk |

## What it needs

The service uses ModemManager, kernel ESP, `ip xfrm`, PipeWire, systemd
and polkit. On startup `imsd --service` watches ModemManager for a single
supported modem. It checks the plugin and driver for MediaTek, or the
`qcom-soc` plugin and QMI port `qrtr0` for Qualcomm. The latter requires
`qmicli`. An empty, ambiguous or unsupported inventory leaves the daemon
waiting for a change. Discovery does not request a bearer or wake the radio.

### MediaTek SoC

The `mtk-soc` backend supports the MT6293 (Gen93) through the
`mt6763-md1` kernel driver and ModemManager's `mtk-soc` plugin.
It also accepts the earlier `mtk` plugin with that same driver.
The modem's manufacturer and model strings play no role in this check.
The backend requires `ccmni-ims0`, ModemManager's proposed
[`Sim.Uicc` and `UiccChannel` interfaces](https://gitlab.freedesktop.org/mobile-broadband/ModemManager/-/merge_requests/1537)
and permission to open a logical channel on the selected SIM.
imsd probes the USIM and sends the network challenge through separate
short-lived channels. The modem plugin supplies the IPv6 address and
ordered P-CSCF list through the IMS bearer's `Ip6Config` dictionary
(`address` and `pcscf`). The daemon owns the bearer, IPv6 configuration, P-CSCF routes
and per-call RTP routing. The `net.catcrafts.IMS1` API remains available.
This backend is experimental. End-to-end VoLTE calls still need verification.

The service enables the ModemManager voice provider and offers AES-CBC
on this backend by default. It allows up to 360 seconds for a pending
Connect followed by Disconnect and DeleteBearer. Starting it requests a live
IMS connection. It requires a single modem registered on LTE, a
supported USIM and no call in progress. imsd reads the serving
network from ModemManager and requests roaming permission for the IMS
bearer only when the modem is already roaming. A change of operator or
roaming status ends the session. ModemManager continues to handle SMS.

The optional Gen93 transport (`--check-transport` or `--gen93`) addresses
the first subscription. The same unlocked SIM must stay selected and
pass the USIM probe. If ModemManager publishes a primary slot or
a slot list, it must agree with the first subscription. Kernels reporting
per-subscription events must attribute the sole USIM detection to index
zero. Older kernels provide totals only. Normal startup uses AT activation
and leaves this transport unused.

The service uses the same readiness checks as a manual
`IMSD_BACKEND=mtk-soc imsd --wait-ready`. It waits for an unlocked SIM,
a registered LTE modem, the operator and the SIM's UICC interface.
It rechecks readiness on D-Bus events and starts the normal connection
automatically when eligible. A refused or unanswered USIM probe or
bearer request ends the attempt. The session keeps the original
ModemManager owner, modem and unlocked SIM.
A lock or SIM replacement during creation prevents connection. Later
changes fail the session health check. The original one-shot startup
and diagnostic options are unchanged.

An interrupted registration under `--wait-ready` can request another
discovery pass with exit status 75. This requires an active registration
without a pending network hold and successful local cleanup. When the
original modem remains available, the IMS bearer must be gone from its
list and its D-Bus object path.
If radio power-off removes the modem while the
manager is running, imsd checks the original manager for the modem and
the separately exported bearer. Both paths must be gone for this
recovery case. After loss of the manager or bus, the next pass must
still verify that no IMS bearer is present. The unit waits 15 seconds before
retrying and limits starts to three per five minutes. It leaves a failed
initial activation, an incomplete cleanup or a deliberate stop alone.
The SIP engine keeps its existing refusal and delay policy.

Some modems stay on circuit-switched service until a client requests
packet attachment. With `--wait-ready`, set `MT6293_AUTO_ATTACH=1` to
let imsd request attachment from ModemManager after the idle checks
and USIM probe. LTE must be allowed in the current radio modes. The
daemon waits for both packet attachment and LTE registration before
creating the IMS bearer. It leaves the initial APN, radio modes and
ordinary data profiles alone. Attachment is modem-wide and can use
carrier service even with desktop mobile data disabled. Stopping imsd
releases its IMS bearer and leaves packet attachment to ModemManager.

With a matching ModemManager plugin that supports both links, one
Internet or dedicated MMS connection on `ccmni0` can stay up while
imsd starts. These services share the same data port. Dedicated MMS
requires an explicit IPv4 profile without authentication. Disconnected
profiles may remain present. A second IMS bearer, an unrecognized
profile or an inconsistent connection state prevents startup.
The NetworkManager integration must disconnect its data bearer by path.
A modem-wide disconnect also releases IMS. imsd changes only its own
bearer and never configures the shared data interface. On a modem limited
to one bearer, IMS still occupies the slot until released.

The backend takes its local address and IPv6 proxies from the connected
bearer. It ignores `DEV`, `LOCAL`, `PCSCF`, `PCSCF_DISCOVERED`, `RESUME`
and `RTP_PORT`. It disables SIP and media dumps. Media peers must be unicast
IPv6 literals in the SDP answer. Expanded and compressed forms select the
same route.

When the modem supplies a link-local address, imsd solicits the IPv6
prefix and renews the same address before its preferred lifetime ends.
Time asleep counts toward expiry.
A missing reply leaves the existing deadline in force. Loss of the
original modem service, bearer or address ends the session, as does a
withdrawn, changed or expired prefix. Start a new session to use a new
prefix. A static address from the modem needs no renewal.

At session startup imsd checks `suspend_retention` on the `mt6763-md1`
device behind the connected IMS interface. With a value of `1`, imsd
arms a single wake alarm for the next registration, subscription or
IPv6 lease deadline. It can renew the registration and subscription
early on a normal wake during the final tenth of the interval, up to two
minutes before the alarm. Teardown cancels the alarm. With any other
value or an older driver, imsd refreshes while awake and leaves no idle
alarm for a bearer that suspend will release. ModemManager and imsd then
establish a new session after resume. Calls and outgoing texts retain
their sleep protection in either mode.

For a firewall that requires per-call authorization, set
`MT6293_RTP_POLICY=1` and provide a local policy service following
AGENTS.md §7.6. imsd will wait for approval of the negotiated UDP flow
before starting media. A missing or disconnected policy service ends
the call. Leave the option off if no policy service is installed.

## Install and configure

Install imsd and its systemd unit from packages built from this tree.
The experimental voice provider also requires a compatible ModemManager
build. The upstream binary releases have different desktop integration.

## Dialers

Use the desktop's normal ModemManager backend, including the stock
telephony service on Plasma Mobile or the `mm` provider in GNOME Calls.
If an earlier installation disabled the desktop's modem service or
overrode the dialer's provider, restore its default configuration.

Direct clients can still use `net.catcrafts.IMS1`. Its polkit action
`net.catcrafts.IMS1.Voice` grants call control to the active local
session and root.

### Experimental ModemManager voice provider

With a ModemManager build that supports the experimental
`org.freedesktop.ModemManager1.IMSProvider` interface, MediaTek enables
the provider automatically. For QMI set `MM_IMS_PROVIDER=1` in
`/etc/imsd.env`. A dialer can then use
ModemManager's standard Voice and Call interfaces. ModemManager applies
its voice authorization policy. Only its current system-bus owner can
read the provider snapshots or request call control.

The provider accepts one ordinary call at a time. Outgoing numbers have
5 to 15 digits and an optional leading `+`. National numbers retain their
trunk prefix and use the home domain as the phone context. Emergency
calls stay with ModemManager. This path does not provide emergency
service or SMS. A provider dial requires a live IMS registration. Losing
the ModemManager owner ends the session.

With one established IMS call, ModemManager's `Voice.HoldAndAccept`
requests hold or resume. The provider reports a held call after the
network accepts the change and the media process has stopped. Resume
negotiates two-way audio again. DTMF is unavailable during negotiation
and on hold. The separate IMS1 interface continues to show an established
call as active.

## SMS over IMS

Off unless `SMS_OVER_IMS=1` is set in `/etc/imsd.env`. On, imsd sends texts
over the IMS registration it already holds, through the SIM's service
centre or the one `SMSC` names, and receives texts over IMS;
its store for received texts is `/var/lib/imsd/sms`, and a text in it stays
until a messaging app deletes it. Apps that read ModemManager, such as Spacebar and
Chatty, do not see texts that arrive this way; `imsd-messages` is the app built
for imsd's `net.catcrafts.IMS1.Messaging` interface. The details are
in AGENTS.md: the behaviour and the store in §7.9, the interface in §8.4,
what was verified on which network in §5.

## Full config:

Configuration is environment variables in `/etc/imsd.env`, none are required.

| Variable | Default | Meaning |
|---|---|---|
| `IMSD_BACKEND` | `auto` for the service, `qmi` for manual runs | Override detection with `qmi` or `mtk-soc`. The legacy name `mt6293` remains valid. |
| `MT6293_AUTO_ATTACH` | `0` | With the MediaTek SoC backend and `--wait-ready`, set to `1` to request packet attachment on an eligible detached modem. |
| `MM_IMS_PROVIDER` | `1` on MediaTek, `0` on QMI | Set to `0` to disable or `1` to provide ordinary voice calls to a compatible ModemManager on the system bus. Disabled in `--session` mode. |
| `MM_MODEM_PATH` | *(from the IMS bearer)* | ModemManager modem object path for the provider. The QMI service gets it from `ims-pdn-up.sh`. A manual QMI launch must supply it. The MediaTek SoC backend always uses the modem selected at bearer activation. |
| `MT6293_RTP_POLICY` | `0` | Set to `1` to require local firewall approval, report media counters over the private connection and log numeric INVITE responses and the selected codec. |
| `PCSCF` | *(the first of `PCSCF_DISCOVERED`)* | P-CSCF address (IPv6), exactly one — not a comma-separated list — in RFC 5952 §4 form (lowercase, leading zeros dropped, the longest zero run compressed, no brackets — what `ip` prints for a plain IPv6 address; an IPv4-mapped address only as hex, `::ffff:a00:1` — the dotted spelling RFC 5952 §5 and `ip` use for it is refused); upper case, leading zeros, an uncompressed run or brackets are refused at start with the spelling to use (in the packaged unit the bring-up script refuses brackets first, with the rule), a dotted-quad tail with the rule; before 1.0.0 an upper-case, zero-padded or uncompressed `PCSCF=` matched no SA in `ip xfrm`'s text and registered fresh at every restart — an upgraded phone with such a setting stops at start with the spelling to use. Set, it wins over `PCSCF_DISCOVERED`. It is where a fresh registration goes; a registration resumed from the kernel's SAs stays on the P-CSCF it was made to until its next fresh registration. With neither this nor `PCSCF_DISCOVERED` there is no fresh registration: a phone with nothing to resume idles (`idle: no P-CSCF …`), unless a resume failed with its pair still resumable, or the reader did not answer (`PCSCF_DISCOVERY=failed`): those exit non-zero for systemd's restart |
| `PCSCF_DISCOVERED` | *(from the PDN's PCO)* | the IPv6 P-CSCF list the network put in the ims PDN's PCO, comma-separated in the order the modem reports it; the first entry `CanonicalIp6` accepts is used when `PCSCF` is unset. The packaged service gets it from `ims-pdn-up.sh` on QMI, which reads it from the modem with `imsd-pcscf` (at most eight; it routes the first; imsd routes the P-CSCF it uses — the fresh target, the resumed SA peer — itself as well); entries `CanonicalIp6` does not read — an IPv4 address, a name, an IPv6 literal with a zone or a dotted-quad tail (an IPv4-mapped entry in hex only) — are ignored (logged by the engine when the daemon goes on to register); `PCSCF_DISCOVERY=found|none|failed|skipped` beside it says how the list came to be — `failed` (the reader did not answer) makes a daemon with nothing to resume exit 1 for the restart instead of idling. In `/etc/imsd.env` it is a bench seam |
| `IMSD_PCSCF` | `/usr/libexec/imsd-pcscf` | the P-CSCF reader `ims-pdn-up.sh` runs — a bench seam (the mock bench's fake reader; a stub through a unit drop-in on the dev phone), from the environment |
| `PCSCF_PORT` | `5060` | unprotected SIP port for the initial REGISTER |
| `DEV` | `qmapmux0.0` | ims-PDN netdev; QMI setup exports the actual interface to the daemon |
| `LOCAL` | *(auto)* | UE address (compared in RFC 5952 form). The packaged service gets the PDN address ModemManager assigned, from `ims-pdn-up.sh` on QMI; a manual run prefers a global IPv6 on `DEV` that is neither temporary nor `dynamic` (RA-derived), then any non-temporary one, then the first (the kernel's temporary SLAAC address is listed first, and a registration bound to it is lost when the kernel retires it) |
| `USER_AGENT` | `imsd/<version>` | REGISTER User-Agent. Some networks fingerprint UAs; setting your device's stock build string reproduces the stock modem's registration exactly. Empty omits the header |
| `ISIM` | `1` | `0` registers the names derived from the IMSI and answers the challenge in the USIM, as 1.2.2 did. By default a card that has an ISIM registers the identity the ISIM holds (its private identity, home domain and first public identity) and the ISIM is asked for the answer to the challenge; a card without one, or with one imsd cannot use, registers the derived names. The journal's `identity:` line says which. A registration that stands keeps the names it was made under, so a change of the setting shows after a reboot |
| `STATE_FILE` | `/var/lib/imsd/imsreg.state` (root) / `$XDG_STATE_HOME/imsd/imsreg.state` | persisted registration context for warm resume |
| `HOLDS_FILE` | `/run/imsd.holds` (root) / `$XDG_RUNTIME_DIR/imsd.holds` (`/tmp/imsd.holds` without a runtime dir) | the waits the network imposed (a `Retry-After`, the refusal schedule), where that schedule stands whether the old registration is gone (`old_gone`) and the refusal count (`refusals`: a resume refused without a Retry-After at a start with no fresh target is one, the restart's the second), kept across a restart of imsd for the PDN they were set on — not across a reboot; `/dev/null` switches the file off (only a regular file is ever removed; anything else is emptied). `imsd-handover.sh` honours it too |
| `RESUME` | `auto` | `0` forces a fresh registration (ignores a warm SA) where there is a fresh target; with none the untried pair is removed and the bring-up ends as AGENTS §7.2 (the daemon's own bring-up) step 1 says |
| `REFRESH_INTERVAL` | *(auto)* | re-REGISTER period in seconds, normally half the grant within 120–1800 s. A retained managed bearer reserves retry time even for a shorter grant. |
| `CRLF_KEEPALIVE` | `0` | whole seconds between CRLF keepalives (RFC 5626 §4.4.1) on an idle TCP flow to the P-CSCF; `0` or an empty value sends none (until 1.2.3 imsd sent one every 30 s; AGENTS.md §13 has what that costs a phone). For a network that drops a flow it hears nothing on (AGENTS.md §7.2, the daemon's bring-up, step 5). Any other value that is no whole number of seconds is reported in the journal and sends none |
| `EALG` | `aes-cbc` on MediaTek, `aes-cbc,null` on QMI | the ESP ciphers offered, in order: a comma-separated list of `aes-cbc`, `null` (no encryption) and `des-ede3-cbc`; a name imsd cannot install is ignored with a journal line. From the 401's `Security-Server` list imsd selects the `ipsec-3gpp` mechanism the P-CSCF put the SPIs on when it is the only such entry and one of the offer, else the mechanism of the offer with the highest preference (the `q` of RFC 3329 §2.3.1), and takes the SPIs/ports from the entry carrying them (some cores list every mechanism they support and put the SPIs on the one they applied); when no entry matches, the P-CSCF's SPI-carrying entry is taken as listed (`hmac-md5-96`, an absent `ealg` = null) where imsd can install it, and the journal says so. The offer is logged at bring-up beside the SIP transport, the line, the selection and the SA parameters at every fresh registration |
| `SIP_TRANSPORT` | `auto` | transport of the protected leg (the second REGISTER and everything after it): `tcp`, `udp`, or `auto` = TCP, falling back to a fresh registration over UDP when the P-CSCF leaves two TCP connects unanswered — but only on a phone that has never registered over TCP: once the state file records a TCP registration, a silent connect is treated as an outage, not a policy (delete the file or set `udp` to override, e.g. after a SIM change). The challenge (first REGISTER) is always UDP. Over UDP a REGISTER or INVITE larger than ~1.2 KB leaves as IPv6 fragments at the ims PDN's 1280-byte MTU (the journal says so once per flow); there are no SIP retransmission timers over UDP yet, so a lost datagram costs a timeout. The SAs, the listener and the firewall rule cover both transports |
| `SMS_OVER_IMS` | `0` | `1` takes short messages over IMS (AGENTS.md §7.9): the REGISTER Contact advertises `+g.3gpp.smsip` and `net.catcrafts.IMS1.Messaging.Send` submits one; off, imsd does not advertise it and refuses `Send` (AGENTS.md §7.9 says how imsd answers a text the network sends anyway) |
| `SMSC` | *(EF_SMSP)* | the service centre a submission is addressed to, in international form (`+31653131313`; spaces, dashes and dots dropped; a national or `00`-prefixed number, or a `*` or `#` in it, is refused at bring-up); unset, imsd reads the (U)SIM's EF_SMSP record 1. Without either, `Send` fails with the reason |
| `EMERGENCY_NUMBERS` | *(empty)* | comma-separated additions to the builtin 112/911 emergency numbers (e.g. a private test core's short code). SIM `EF_ECC` is not read yet. |
| `RTP_PORT` | `50004` | local RTP port advertised in SDP |
| `PRECOND` | `0` | `1` offers SDP QoS preconditions |
| `CODECS` | *(empty — defaults)* | comma-separated codec preference list over `AMR-WB`, `AMR` (or `AMR-NB`), `PCMA`, `PCMU`: restricts and orders both the codecs offered on an outgoing call and those accepted from an inbound offer (default: offer AMR-WB + AMR, accept all four in that order). A bench knob — a network whose gateway transcodes every caller up to AMR-WB otherwise never lets the narrowband path run |
| `DUMP_SIP` | `0` | `1` writes dumps of a fresh registration's REGISTER 200 and of the SUBSCRIBE 200s, the last refused REGISTER or SUBSCRIBE final (`imsd-register-fail.raw`, `imsd-subscribe-fail.raw`), the last incoming call's INVITE (`imsd-invite-in.raw`), the last outgoing INVITE (`imsd-invite-out.raw`), the last inbound MESSAGE outside a call's dialog (`imsd-message-in.raw`) and the last MESSAGE a submission started with (`imsd-message-out.raw`), mode 0600, for debugging; a received message is dumped as imsd reads it, its folded header lines joined — they contain your IMSI/MSISDN and addresses, and the two MESSAGE dumps the text of a short message. A refused REGISTER or SUBSCRIBE is logged with its status line and any Retry-After / Warning / Reason / Server headers |
| `DUMP_DIR`, `OUT_DIR` | state dir | where dumps / per-call media stats land |
| `IMSD_MEDIA` | *(auto)* | path to `imsd-media` (default: next to `imsd`, else `/usr/libexec/imsd-media`) |
| `IMSD_ENV` | `/etc/imsd.env` | the configuration file's path — a bench seam for manual runs of `ims-pdn-up.sh` (the packaged unit reads `/etc/imsd.env` through `EnvironmentFile=`). The file's existence changes nothing |

The protected client/server ports are fixed at 45061/45062
(`imsd::util::PortUc`/`PortUs`) — changing them in source also requires
updating the firewall rules `ims-pdn-up.sh` installs.

### imsd-media (per-call, set through imsd's environment)

Each call publishes mono capture and playback streams to the session user's
PipeWire server. Both use the same client and a per-call `node.group`, with
`media.role=Communication`. A session manager must link them to the call
route. Automatic linking to default devices is disabled. A missing microphone
link keeps the RTP clock running with silence. Route changes discard buffered
speech and a server restart recreates the streams.

The three `IMSD_AUDIO_*` names start with an ASCII letter or digit and
may contain letters, digits, dots, underscores and hyphens up to 127
characters. Leave source and sink empty for session policy to select the route.
The special target `0` would disable linking and is rejected.

| Variable | Default | Meaning |
|---|---|---|
| `MIC`, `PLAY` | `1`, `1` | uplink mic capture / downlink playout via PipeWire, as imsd passes them (`imsd-media` started by hand defaults both to off) |
| `AUDIO_USER` | *(auto)* | account whose PipeWire session carries call audio; imsd sets it per call from logind's seat0 session. Set in imsd's own environment it pins an account instead |
| `IMSD_AUDIO_SOURCE`, `IMSD_AUDIO_SINK` | *(unset)* | Optional explicit PipeWire targets for standalone setups. A pinned stream requests only that target with fallback and moves disabled. |
| `IMSD_AUDIO_REMOTE` | *(unset)* | Optional PipeWire server name in the audio user's runtime directory. |
| `GAIN`, `PLAY_GAIN` | `10`, `1.0` | uplink / downlink gain, as imsd passes them (`imsd-media` started by hand defaults `GAIN` to `1.0`) |
| `AMR_MODE` | `2` | AMR encoder mode of whichever AMR codec is active, as imsd passes it (12.65 kbit/s for AMR-WB; `imsd-media` started by hand defaults to 2 for AMR-WB and 7 for AMR) |
| `DTX` | `0` | encoder discontinuous transmission |
| `MEDIA_TIMEOUT` | `6.0` | seconds of downlink silence before exit 3 (far-end-hangup signal) |
| `RTP_DUMP` | `0` | `1` captures raw downlink RTP next to the stats file |

## D-Bus ABI

`net.catcrafts.IMS1` at `/net/catcrafts/IMS1`. The ABI is frozen.

| Member | Signature |
|---|---|
| `Dial(number)` | `s → s` (callUni) |
| `HangUp(callUni)` | `s` |
| `Accept(callUni)` | `s` |
| `SendDtmf(callUni, tones)` | `ss` |
| `GetCalls()` | `→ aa{sv}` |
| `GetStatus()` | `→ a{sv}` |
| `CallAdded` | `s a{sv}` |
| `CallStateChanged` | `s s s` (callUni, state, reason) |
| `CallDeleted` | `s` |
| `RegistrationChanged` | `b` |

### `net.catcrafts.IMS1.Messaging` (since 1.2.0)

A second interface on the same object, for short messages over IMS
(`SMS_OVER_IMS=1`). Additive: the interface above is unchanged. Frozen as of
1.2.0: its members and their signatures stay as they are, and a dictionary
imsd gives may gain a key.

| Member | Signature |
|---|---|
| `Send(number, text, options)` | `ssa{sv} → s` (id); options: `status-report` (b, ask the SC to report delivery). Refused with `NotSupported` while SMS over IMS is off |
| `GetStatus()` | `→ a{sv}`: `enabled` (b), `smsc` (s), `ppi` (s, the own number in the daemon's last status, e.g. `tel:+31612345678`), `operator` (s, the SIM's operator id in that status), `registered` (b), `subscribers` (u) |
| `Subscribe()` | `→` nothing: the calling connection receives `Received` and `StateChanged` from now on (unicast, never broadcast: to subscribers, and a submission's `sent` / `failed` also to its `Send` caller); subscribe again when imsd's name reappears on the bus |
| `List()` | `→ a(sa{sv})`: the stored messages, by the arrival second on the phone's wall clock, then within a run the sequence number (a 1970 clock before the first time sync sorts first; the SC's `timestamp` is the real chronology), each the id and the dictionary `Received` carries; `IOError` when a store that is there cannot be read |
| `Delete(id)` | `s`: removes a stored message |
| `Received` | `s a{sv}` (id, message: `from`, `text`, `timestamp` (the SC's, as `2026-10-16T22:50:00+02:00`), `received` (x), `sc`, `to` (when the daemon held an own number at receipt: that number, e.g. `tel:+31612345678`), `operator` (the SIM's operator id at receipt), `class` (i, -1 none), `pid` (y), `dcs` (y), `segments` (i), `message-waiting` (b), `port-dst`/`port-src` (u, when addressed to a port), `data` (ay, 8-bit data), `pdu` (ay, the SMS-DELIVER as received; of a concatenated message, the segment that completed it)) |
| `StateChanged` | `s s s` (id, state, reason): `sent` (every segment accepted by the SC; AGENTS.md §7.9 has what counts as accepted when a segment was sent twice), `failed` (why), and with a status report `delivered` (every segment), `delivery-pending`, `delivery-failed` — each speaks for the whole message, never for one segment, and `delivery-pending` can come more than once |

`Send`, `Subscribe`, `List` and `Delete` are gated by polkit's `net.catcrafts.IMS1.Messaging`.

## License

GPL-3.0-only - see [LICENSE](LICENSE).

## Funding

https://catcrafts.net/shop/donation - see [FUNDING](FUNDING.yml)

## Copyright

Copyright (C) 2026 Catcrafts® [catcrafts.net](https://catcrafts.net/)
