// SPDX-License-Identifier: GPL-3.0-only

#include <errno.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <unistd.h>

import std;

#include "mm/discovery.hpp"
#include "mm/bearer.hpp"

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

static constexpr unsigned Events =
    IN_CREATE | IN_DELETE | IN_MOVED_FROM | IN_MOVED_TO | IN_ATTRIB | IN_ONLYDIR | IN_DONT_FOLLOW |
    IN_DELETE_SELF | IN_MOVE_SELF;

void Discovery::Changed(unsigned delay) {
    // MM publishes several interfaces in one burst.
    if (!debounce_) debounce_ = g_timeout_add(delay, [](gpointer data) -> gboolean {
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
    for (auto key : {"State", "AccessTechnologies", "Sim", "UnlockRequired", "Drivers", "Plugin",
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

void Discovery::WatchRuntime() {
    int next = inotify_add_watch(notify_.fd, dir_.c_str(), Events);
    if (next < 0 && errno != ENOENT && errno != ENOTDIR && errno != ELOOP) failed_ = true;
    if (runtime_ >= 0 && runtime_ != next) inotify_rm_watch(notify_.fd, runtime_);
    runtime_ = next;
}

void Discovery::FileEvents() {
    alignas(inotify_event) char buffer[4096];
    ssize_t size = read(notify_.fd, buffer, sizeof(buffer));
    if (!size || (size < 0 && errno != EINTR && errno != EAGAIN)) failed_ = true;
    for (ssize_t i = 0; i < size;) {
        auto& e = *reinterpret_cast<const inotify_event*>(buffer + i);
        i += sizeof(e) + e.len;
        std::string_view name = e.len ? e.name : "";
        if (e.wd == parent_ && (e.mask & (IN_IGNORED | IN_UNMOUNT | IN_DELETE_SELF | IN_MOVE_SELF))) {
            failed_ = true;
            return;
        }
        // Overflow can hide an IN_IGNORED for the parent too.
        if ((e.mask & IN_Q_OVERFLOW) &&
            inotify_add_watch(notify_.fd, parentDir_.c_str(), Events) != parent_) {
            failed_ = true;
            return;
        }
        if ((e.mask & IN_Q_OVERFLOW) || (e.wd == parent_ && name == basename_) ||
            (e.wd == runtime_ && !e.len)) {
            WatchRuntime();
            Changed();
        } else if (e.wd == runtime_ && (name == cardName_ || name == handoffName_))
            Changed();
    }
}

Discovery::Discovery(GDBusConnection* bus, const std::filesystem::path& handoff,
                     const std::filesystem::path& card, int stopFd)
    : bus_(bus), dir_(handoff.parent_path()),
      parentDir_(dir_.parent_path()), basename_(dir_.filename()),
      handoffName_(handoff.filename()), cardName_(card.filename()),
      notify_(inotify_init1(IN_NONBLOCK | IN_CLOEXEC)) {
    Check(notify_.fd >= 0 && stopFd >= 0);
    parent_ = inotify_add_watch(notify_.fd, parentDir_.c_str(), Events);
    Check(parent_ >= 0);
    WatchRuntime();
    Check(!failed_);
    files_ = g_unix_fd_add(notify_.fd, G_IO_IN, [](int, GIOCondition, gpointer data) -> gboolean {
        static_cast<Discovery*>(data)->FileEvents();
        return G_SOURCE_CONTINUE;
    }, this);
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
    g_source_remove(files_);
    g_source_remove(stop_);
}

bool Discovery::CardReady() const {
    struct stat dir{}, socket{};
    return lstat(dir_.c_str(), &dir) == 0 && S_ISDIR(dir.st_mode) && dir.st_uid == geteuid() &&
           (dir.st_mode & 07777) == 0700 && lstat((dir_ / cardName_).c_str(), &socket) == 0 &&
           S_ISSOCK(socket.st_mode) && socket.st_uid == geteuid() && (socket.st_mode & 07777) == 0600;
}

void Discovery::Wait(unsigned retryDelay) {
    if (retryDelay) Changed(retryDelay);
    while (!changed_ && !stopped_ && !failed_ && !g_dbus_connection_is_closed(bus_))
        g_main_context_iteration(nullptr, TRUE);
    if (stopped_) throw DiscoveryStopped{};
    Check(!failed_ && !g_dbus_connection_is_closed(bus_));
    changed_ = false;
}

} // namespace imsd::mm
