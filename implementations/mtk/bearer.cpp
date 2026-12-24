// SPDX-License-Identifier: GPL-3.0-only

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <sys/stat.h>
#include <unistd.h>

import std;

#include "mtk/bearer.hpp"
#include "io.hpp"
#include "mtk/link.hpp"

namespace imsd::mtk_soc {

using mm::Check;
using mm::Field;
using mm::Flag;
using mm::Number;
using mm::Text;
using mm::Value;

static void CheckPlatform(const Value& modem) {
    auto plugin = Text(modem, "Plugin");
    auto drivers = Field(modem, "Drivers", "as");
    GVariantIter iter;
    g_variant_iter_init(&iter, drivers.get());
    const char* driver;
    while (g_variant_iter_next(&iter, "&s", &driver))
        if (Supports(plugin, driver)) return;
    throw std::runtime_error("unsupported MediaTek SoC modem");
}

Handoff ParseHandoff(const std::string& data, const Value& bearer, bool allowRoaming) {
    Check(data.size() < 512 && data.find('\0') == std::string::npos);
    std::istringstream input(data);
    std::map<std::string, std::string> env;
    for (std::string line; std::getline(input, line);) {
        auto sep = line.find('=');
        Check(sep != std::string::npos && sep && sep + 1 < line.size());
        Check(env.emplace(line.substr(0, sep), line.substr(sep + 1)).second);
    }
    Check(env.size() == 4 && env.at("DEV") == Device && env.at("PCSCF_DISCOVERY") == "found");
    Handoff result{env.at("LOCAL"), {}};
    auto ip = Field(bearer, "Ip6Config", "a{sv}");
    auto props = Field(bearer, "Properties", "a{sv}");
    Check(Flag(bearer, "Connected") && Text(bearer, "Interface") == Device &&
          Text(ip, "address") == result.local && Number(props, "apn-type") == 4 &&
          Text(props, "apn") == "ims" && Flag(props, "allow-roaming") == allowRoaming && Number(props, "ip-type") == 4);
    if (ValidLinkLocal(result.local))
        Check(Number(ip, "method") == 3 && Number(ip, "prefix") == 64);
    else
        Check(ValidAddress(result.local) && Number(ip, "method") == 2 && Number(ip, "prefix") == 128);
    auto& list = env.at("PCSCF_DISCOVERED");
    Check(list.back() != ',');
    std::istringstream servers(list);
    for (std::string server; std::getline(servers, server, ',');) {
        Check(ValidAddress(server) && server != result.local && result.servers.size() < Platform::ProxyCount &&
              (result.servers.empty() || result.servers.front() != server));
        result.servers.push_back(server);
    }
    Check(!result.servers.empty());
    return result;
}

std::string ReadHandoff(const std::string& path) {
    link::Fd file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat st{};
    Check(file.fd >= 0 && fstat(file.fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
          (st.st_mode & 07777) == 0600 && st.st_size > 0 && st.st_size < 512);
    char data[512];
    ssize_t size = read(file.fd, data, sizeof(data));
    Check(size == st.st_size);
    return std::string(data, static_cast<std::size_t>(size));
}

mm::Value Bearer::Registered(int state, bool* needsAttach) const {
    mm::Check(!stopping_() && Owner() == owner_);
    auto modem = Properties(modem_, mm::Modem);
    CheckPlatform(modem);
    if (!sim_.empty()) mm::Check(UnlockedSim(modem) == sim_);
    auto reg = Properties(modem_, mm::Gpp);
    mm::Check(g_variant_get_int32(mm::Field(modem, "State", "i").get()) == state &&
              mm::RegisteredNetwork(reg) == network_);
    auto access = mm::Number(modem, "AccessTechnologies");
    if (autoAttach_) {
        auto modes = mm::Field(modem, "CurrentModes", "(uu)");
        guint32 allowed;
        g_variant_get_child(modes.get(), 0, "u", &allowed);
        mm::Check(allowed & (1u << 3)); // MM_MODEM_MODE_4G
        auto packet = mm::Number(reg, "PacketServiceState");
        if (needsAttach && packet == 1) { // detached, possibly still on GSM
            mm::Check(access != 0);
            *needsAttach = true;
            return modem;
        }
        mm::Check(packet == 2); // attached
    }
    mm::Check(access == (1u << 14)); // MM_MODEM_ACCESS_TECHNOLOGY_LTE
    return modem;
}

mm::Value Bearer::Idle(bool* needsAttach) const {
    auto props = Registered(8, needsAttach); // registered
    auto voice = Properties(modem_, mm::Voice);
    mm::Check(!mm::Flag(voice, "EmergencyOnly") && !g_variant_n_children(mm::Field(voice, "Calls", "ao").get()));
    auto list = Call(modem_.c_str(), mm::Modem, "ListBearers", nullptr, "(ao)");
    mm::Check(g_variant_n_children(list.get()) == (path_.empty() ? 0u : 1u));
    if (!path_.empty()) {
        const char* path;
        g_variant_get_child(list.get(), 0, "&o", &path);
        mm::Check(path_ == path);
    }
    struct stat st{};
    mm::Check(lstat(files_.handoff.c_str(), &st) < 0 && errno == ENOENT && !stopping_());
    return props;
}

void Bearer::Attach() const {
    std::println(std::cerr, "imsd: requesting MT6293 packet attachment");
    try {
        Call(modem_.c_str(), mm::Gpp, "SetPacketServiceState", g_variant_new("(u)", 2u), "()", 65);
    } catch (const std::runtime_error&) {
        std::println(std::cerr, "imsd: MT6293 packet attachment unconfirmed");
    }
    if (stopping_()) throw mm::DiscoveryStopped{};
    mm::Check(Owner() == owner_ && UnlockedSim(Properties(modem_, mm::Modem)) == sim_ &&
              Owner() == owner_);
}

void Bearer::Discover(int waitFd) {
    mm::Discovery changes(bus_.get(), files_.handoff, Platform::CardSocket, waitFd);
    std::tuple<std::string, std::string, std::string> attempted;
    unsigned refused{};
    for (;;) {
        if (stopping_()) throw mm::DiscoveryStopped{};
        peer_ = 0;
        sim_.clear();
        bool attach = false;
        if (changes.CardReady()) {
            try {
                SelectModem();
                sim_ = UnlockedSim(Idle(&attach));
                auto pid = Credential("GetConnectionUnixProcessID");
                bool confirm = false;
                Idle(&confirm);
                mm::Check(pid && attach == confirm && changes.CardReady() && Owner() == owner_ && !stopping_());
                peer_ = pid;
            } catch (const std::runtime_error&) {
                // A missing service, interface, SIM or operator can
                // become available independently during cold boot.
            }
        }
        if (peer_ && attempted == std::tie(owner_, modem_, sim_)) {
            // This modem already answered the USIM probe. A successful
            // packet request alone does not establish LTE registration.
            if (!attach) return;
        } else if (peer_) {
            try {
                mm::Check(probeCard_());
                bool stillDetached = false;
                Idle(&stillDetached);
                mm::Check(Owner() == owner_ && !stopping_());
                if (!stillDetached) return;
                mm::Check(attach && changes.CardReady());
                attempted = std::tie(owner_, modem_, sim_);
                Attach();
                // ModemManager may have published LTE during the call.
                continue;
            } catch (const mm::CardPeerMissing& missing) {
                // listen() has no inotify event after bind and chmod.
                // Retry only that pre-send race, then await a real change.
                if (missing.notListening && refused < 3) {
                    changes.Wait(200u << refused++);
                    continue;
                }
            }
        }
        refused = 0;
        changes.Wait();
    }
}

Handoff Bearer::CurrentHandoff() const {
    Registered(11); // connected
    auto props = Properties(path_, mm::Session);
    auto data = ParseHandoff(ReadHandoff(files_.handoff), props, network_.roaming);
    mm::Check(!stopping_() && Owner() == owner_);
    return data;
}

void Bearer::Activate(bool gen) {
    auto connect = [&] {
        if (peer_) Registered(8);
        mm::Check(!stopping_() && Owner() == owner_);
        Call(path_.c_str(), mm::Session, "Connect", nullptr, "()", 190);
        mm::Check(!stopping_() && Owner() == owner_);
    };
    auto target = files_.dir + "/at-bearer";
    if (gen) {
        struct stat st{};
        mm::Check(lstat(target.c_str(), &st) < 0 && errno == ENOENT);
        if (management::HasActivation(files_.md1)) {
            // ModemManager may relinquish the bus name while its process
            // and the kernel control socket both remain alive.
            management::Connect(files_.md1, files_.dir + "/activate", path_,
                           Credential("GetConnectionUnixProcessID"), stopping_,
                           [&] { return Owner() == owner_; }, connect);
        } else connect();
        return;
    }
    // Only this one Connect may trigger explicit AT activation.
    link::Fd marker(open(target.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600));
    mm::Check(marker.fd >= 0);
    ScopedPath cleanup{target};
    mm::Check(write(marker.fd, path_.data(), path_.size()) == static_cast<ssize_t>(path_.size()));
    connect();
}

bool Bearer::CardCurrent() const {
    if (!peer_ || path_.empty()) return false;
    try {
        return !stopping_() && Owner() == owner_ &&
               UnlockedSim(Properties(modem_, mm::Modem)) == sim_ &&
               !stopping_() && Owner() == owner_;
    } catch (const std::runtime_error&) { return false; }
}

mm::Subscriber Bearer::Subscriber() const {
    mm::Check(peer_ && !path_.empty());
    auto modem = Registered(11);
    auto sim = Properties(sim_, mm::Sim);
    mm::Subscriber info{mm::Text(sim, "Imsi"), mm::Text(sim, "OperatorIdentifier"), {}};
    mm::Check(mm::Flag(sim, "Active") && mm::Digits(info.imsi) && mm::Digits(info.operatorId) &&
              (info.operatorId.size() == 5 || info.operatorId.size() == 6) && CardCurrent());
    const char* equipment{};
    if (g_variant_lookup(modem.get(), "EquipmentIdentifier", "&s", &equipment))
        info.equipment = equipment;
    return info;
}

void Bearer::Connect(bool gen, bool transportOnly, int waitFd, bool autoAttach) {
    mm::Check(!bus_ && !stopping_() && (!autoAttach || waitFd >= 0));
    autoAttach_ = autoAttach;
    OpenBus(files_.connection);
    auto card = [&] { Idle(); mm::Check(probeCard_()); Idle(); };
    if (waitFd >= 0) {
        mm::Check(!gen && !transportOnly);
        Discover(waitFd);
    } else {
        SelectModem();
        if (gen || transportOnly) {
            Idle();
            management::Prepare(files_.md1, stopping_, card);
            Idle();
            if (transportOnly) return;
        } else card();
    }
    struct stat dir{};
    mm::Check(lstat(files_.dir.c_str(), &dir) == 0 && S_ISDIR(dir.st_mode) &&
              dir.st_uid == geteuid() && (dir.st_mode & 07777) == 0700);
    GVariantBuilder props;
    g_variant_builder_init(&props, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&props, "{sv}", "apn", g_variant_new_string("ims"));
    g_variant_builder_add(&props, "{sv}", "apn-type", g_variant_new_uint32(4));
    g_variant_builder_add(&props, "{sv}", "allow-roaming", g_variant_new_boolean(network_.roaming));
    g_variant_builder_add(&props, "{sv}", "ip-type", g_variant_new_uint32(4));
    auto result = Call(modem_.c_str(), mm::Modem, "CreateBearer", g_variant_new("(a{sv})", &props), "(o)", 30);
    auto path = g_variant_get_string(result.get(), nullptr);
    mm::Check(mm::ObjectPath(path, "/org/freedesktop/ModemManager1/Bearer/"));
    path_ = path;
    try {
        Idle();
        Activate(gen);
        auto data = CurrentHandoff();
        local = std::move(data.local);
        servers = std::move(data.servers);
    } catch (...) {
        Close();
        throw;
    }
}

bool Bearer::Healthy() const {
    if (path_.empty()) return false;
    try {
        auto data = CurrentHandoff();
        return data.local == local && data.servers == servers;
    } catch (...) { return false; }
}

void Bearer::VerifyIdle() const {
    mm::Check(bus_ && !modem_.empty() && path_.empty());
    Idle();
}

bool Bearer::Close() noexcept {
    if (path_.empty()) return true;
    bool ok = true;
    try {
        if (mm::Flag(Properties(path_, mm::Session), "Connected"))
            Call(path_.c_str(), mm::Session, "Disconnect", nullptr, "()", 75);
    } catch (...) { ok = false; }
    try {
        Call(modem_.c_str(), mm::Modem, "DeleteBearer", g_variant_new("(o)", path_.c_str()), "()", 30);
    } catch (...) { ok = false; }
    path_.clear();
    return ok;
}

} // namespace imsd::mtk_soc
