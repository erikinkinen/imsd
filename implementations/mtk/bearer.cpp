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

void Bearer::RegisteredLTE(int state) const {
    mm::Check(!stopping_() && Owner() == owner_);
    auto modem = Properties(modem_, mm::Modem);
    CheckPlatform(modem);
    auto reg = Properties(modem_, mm::Gpp);
    mm::Check(g_variant_get_int32(mm::Field(modem, "State", "i").get()) == state &&
              mm::Number(modem, "AccessTechnologies") == (1u << 14) &&
              mm::RegisteredNetwork(reg) == network_);
}

void Bearer::Idle() const {
    RegisteredLTE(8); // registered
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
}

Handoff Bearer::CurrentHandoff() const {
    RegisteredLTE(11); // connected
    auto props = Properties(path_, mm::Session);
    auto data = ParseHandoff(ReadHandoff(files_.handoff), props, network_.roaming);
    mm::Check(!stopping_() && Owner() == owner_);
    return data;
}

void Bearer::Activate(bool gen) {
    auto connect = [&] {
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

void Bearer::Connect(bool gen, bool transportOnly) {
    mm::Check(!bus_ && !stopping_());
    OpenBus(files_.connection);
    owner_ = Owner();
    mm::Check(g_dbus_is_unique_name(owner_.c_str()) && Credential("GetConnectionUnixUser") == geteuid());
    FindModem();
    auto card = [&] { Idle(); mm::Check(probeCard_()); Idle(); };
    if (gen || transportOnly) {
        Idle();
        management::Prepare(files_.md1, stopping_, card);
        Idle();
        if (transportOnly) return;
    } else card();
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
