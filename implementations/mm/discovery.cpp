// SPDX-License-Identifier: GPL-3.0-only

#include <errno.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <sys/eventfd.h>
#include <unistd.h>

import std;

#include "mm/discovery.hpp"
#include "mm/bearer.hpp"
#include "mtk/platform.hpp"

namespace imsd::mm {

DiscoveryWake::DiscoveryWake() : wake_(eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC)) {
    int empty = -1;
    Check(wake_.fd >= 0 && target_.compare_exchange_strong(empty, wake_.fd));
}

DiscoveryWake::~DiscoveryWake() {
    target_ = -1;
    while (users_.load()) std::this_thread::yield();
}

void DiscoveryWake::Notify() noexcept {
    int saved = errno;
    ++users_;
    int fd = target_.load();
    std::uint64_t one = 1;
    if (fd >= 0) while (write(fd, &one, sizeof(one)) < 0 && errno == EINTR) {}
    --users_;
    errno = saved;
}

void Discovery::Changed() {
    // MM publishes several interfaces in one burst.
    if (!debounce_) debounce_ = g_timeout_add(100, [](gpointer data) -> gboolean {
        auto& self = *static_cast<Discovery*>(data);
        self.debounce_ = 0;
        self.changed_ = true;
        return G_SOURCE_REMOVE;
    }, this);
}

void Discovery::Signal(GDBusConnection*, const char*, const char*, const char*,
                       const char* member, GVariant* body, gpointer data) {
    auto& self = *static_cast<Discovery*>(data);
    if (std::string_view(member) != "PropertiesChanged") return self.Changed();
    if (!g_variant_is_of_type(body, G_VARIANT_TYPE("(sa{sv}as)"))) return;
    const char* iface;
    g_variant_get_child(body, 0, "&s", &iface);
    std::string_view name = iface;
    if (name != Modem && name != Gpp && name != Voice && name != Session) return;
    // Ignore e.g. periodic SignalQuality updates while the SIM is absent.
    Value updates(g_variant_get_child_value(body, 1), g_variant_unref);
    Value invalid(g_variant_get_child_value(body, 2), g_variant_unref);
    for (auto key : {"State", "AccessTechnologies", "Sim", "UnlockRequired", "Drivers", "Plugin", "Ports",
                     "OperatorCode", "RegistrationState", "Calls", "EmergencyOnly", "Bearers",
                     "CurrentModes", "PacketServiceState", "Connected", "Interface", "Properties",
                     "ProfileId", "Ip4Config", "Ip6Config", "DisconnectRequest", "Suspended"}) {
        Value value(g_variant_lookup_value(updates.get(), key, nullptr), g_variant_unref);
        if (value) return self.Changed();
        GVariantIter iter;
        g_variant_iter_init(&iter, invalid.get());
        const char* field;
        while (g_variant_iter_next(&iter, "&s", &field))
            if (std::string_view(field) == key) return self.Changed();
    }
}

Discovery::Discovery(GDBusConnection* bus, int stopFd) : bus_(bus) {
    Check(stopFd >= 0);
    stop_ = g_unix_fd_add(stopFd, G_IO_IN, [](int, GIOCondition, gpointer data) -> gboolean {
        static_cast<Discovery*>(data)->stopped_ = true;
        return G_SOURCE_CONTINUE;
    }, this);
    auto subscribe = [&](const char* sender, const char* iface, const char* member,
                         const char* path = nullptr, const char* arg = nullptr) {
        return g_dbus_connection_signal_subscribe(bus_, sender, iface, member, path, arg,
                                                  G_DBUS_SIGNAL_FLAGS_NONE, Signal, this, nullptr);
    };
    subscriptions_[0] = subscribe("org.freedesktop.DBus", "org.freedesktop.DBus", "NameOwnerChanged",
                                  "/org/freedesktop/DBus", Service);
    subscriptions_[1] = subscribe(Service, "org.freedesktop.DBus.ObjectManager", "InterfacesAdded", Root);
    subscriptions_[2] = subscribe(Service, "org.freedesktop.DBus.ObjectManager", "InterfacesRemoved", Root);
    unsigned i = 3;
    for (auto iface : {Modem, Gpp, Voice, Session})
        subscriptions_[i++] = subscribe(Service, "org.freedesktop.DBus.Properties", "PropertiesChanged",
                                          nullptr, iface);
}

Discovery::~Discovery() {
    for (auto id : subscriptions_) g_dbus_connection_signal_unsubscribe(bus_, id);
    if (debounce_) g_source_remove(debounce_);
    g_source_remove(stop_);
}

void Discovery::Wait() {
    while (!changed_ && !stopped_ && !g_dbus_connection_is_closed(bus_))
        g_main_context_iteration(nullptr, TRUE);
    if (stopped_) throw DiscoveryStopped{};
    Check(!g_dbus_connection_is_closed(bus_));
    changed_ = false;
}

namespace {

std::optional<Backend> Match(const Value& props) {
    const auto plugin = Text(props, "Plugin");
    GVariantIter iter;
    const char* name;
    auto drivers = Field(props, "Drivers", "as");
    g_variant_iter_init(&iter, drivers.get());
    while (g_variant_iter_next(&iter, "&s", &name))
        if (mtk_soc::Supports(plugin, name)) return Backend::MediaTek;

    // Both the card reader and the P-CSCF reader address QRTR node 0.
    // An arbitrary USB QMI port cannot use that transport.
    if (plugin != "qcom-soc") return {};
    auto ports = Field(props, "Ports", "a(su)");
    g_variant_iter_init(&iter, ports.get());
    constexpr unsigned QmiPort = 6; // MM_MODEM_PORT_TYPE_QMI
    unsigned type;
    while (g_variant_iter_next(&iter, "(&su)", &name, &type))
        if (type == QmiPort && std::string_view(name) == "qrtr0") return Backend::Qmi;
    return {};
}

class Detector : private Client {
public:
    Selection Wait(int stopFd, GDBusConnection* connection) {
        OpenBus(connection);
        Discovery changes(bus_.get(), stopFd);
        for (;;) {
            try {
                SelectModem(false);
                auto backend = Match(Properties(modem_, Modem));
                if (backend && Owner() == owner_) return {*backend, modem_};
            } catch (const std::runtime_error&) {
                // Owner, inventory and properties can appear independently.
            }
            changes.Wait();
        }
    }
};

} // namespace

Selection DetectBackend(int stopFd, GDBusConnection* connection) {
    return Detector{}.Wait(stopFd, connection);
}

} // namespace imsd::mm
