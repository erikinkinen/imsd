// SPDX-License-Identifier: GPL-3.0-only

#include <gio/gio.h>
#include <unistd.h>

import std;

#include "mm/bearer.hpp"

namespace imsd::mm {

bool MayRecover(bool waitReady, bool registered, bool held, bool stopping) {
    return waitReady && registered && !held && !stopping;
}

void Check(bool ok) {
    if (!ok) throw std::runtime_error("ModemManager IMS bearer unavailable");
}

bool Digits(std::string_view value) {
    return !value.empty() && value.find_first_not_of("0123456789") == std::string_view::npos;
}

bool ObjectPath(std::string_view path, std::string_view prefix) {
    return path.size() <= 128 && path.starts_with(prefix) && Digits(path.substr(prefix.size()));
}

Value Field(const Value& dict, const char* key, const char* type) {
    Value value(g_variant_lookup_value(dict.get(), key, G_VARIANT_TYPE(type)), g_variant_unref);
    Check(value != nullptr);
    return value;
}

std::string Text(const Value& dict, const char* key) {
    return g_variant_get_string(Field(dict, key, "s").get(), nullptr);
}

unsigned Number(const Value& dict, const char* key) {
    return g_variant_get_uint32(Field(dict, key, "u").get());
}

bool Flag(const Value& dict, const char* key) {
    return g_variant_get_boolean(Field(dict, key, "b").get());
}

unsigned ProfileNumber(const Value& props, const char* key) {
    Value value(g_variant_lookup_value(props.get(), key, nullptr), g_variant_unref);
    if (!value) return 0;
    Check(g_variant_is_of_type(value.get(), G_VARIANT_TYPE_UINT32));
    return g_variant_get_uint32(value.get());
}

Network RegisteredNetwork(const Value& reg) {
    auto code = Text(reg, "OperatorCode");
    Check((code.size() == 5 || code.size() == 6) && Digits(code));
    // MMModem3gppRegistrationState includes CSFB-not-preferred variants.
    switch (Number(reg, "RegistrationState")) {
        case 1: case 9: return {code, false};
        case 5: case 10: return {code, true};
        default: throw std::runtime_error("ModemManager not registered");
    }
}

void Client::OpenBus(GDBusConnection* connection) {
    bus_.reset(connection ? G_DBUS_CONNECTION(g_object_ref(connection)) :
                            g_bus_get_sync(G_BUS_TYPE_SYSTEM, nullptr, nullptr));
    Check(bus_ != nullptr);
    // Keep the process alive for IPsec and link rollback on bus loss.
    g_dbus_connection_set_exit_on_close(bus_.get(), FALSE);
}

Value Client::Call(const char* path, const char* iface, const char* method, GVariant* args,
                   const char* reply, int timeout) const {
    auto dest = std::string_view(iface) == "org.freedesktop.DBus" ? iface : owner_.c_str();
    Value result(g_dbus_connection_call_sync(bus_.get(), dest, path, iface, method, args,
                 G_VARIANT_TYPE(reply), G_DBUS_CALL_FLAGS_NO_AUTO_START,
                 timeout * 1000, nullptr, nullptr), g_variant_unref);
    if (!result) throw std::runtime_error(std::string("ModemManager D-Bus request failed: ") + method);
    if (g_variant_n_children(result.get()) != 1) return result;
    return {g_variant_get_child_value(result.get(), 0), g_variant_unref};
}

std::string Client::Owner() const {
    auto name = Call("/org/freedesktop/DBus", "org.freedesktop.DBus", "GetNameOwner",
                     g_variant_new("(s)", Service), "(s)");
    return g_variant_get_string(name.get(), nullptr);
}

bool Client::HasOwner(const char* name) const {
    auto present = Call("/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner",
                        g_variant_new("(s)", name), "(b)");
    return g_variant_get_boolean(present.get());
}

unsigned Client::Credential(const char* method) const {
    auto id = Call("/org/freedesktop/DBus", "org.freedesktop.DBus", method,
                   g_variant_new("(s)", owner_.c_str()), "(u)");
    return g_variant_get_uint32(id.get());
}

Value Client::Properties(const std::string& path, const char* iface) const {
    return Call(path.c_str(), "org.freedesktop.DBus.Properties", "GetAll",
                g_variant_new("(s)", iface), "(a{sv})");
}

Value Client::ManagedObjects() const {
    return Call(Root, "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
                nullptr, "(a{oa{sa{sv}}})", 8);
}

void Client::FindModem() {
    auto objects = ManagedObjects();
    GVariantIter iter;
    g_variant_iter_init(&iter, objects.get());
    const char* path;
    GVariant* interfaces;
    while (g_variant_iter_next(&iter, "{&o@a{sa{sv}}}", &path, &interfaces)) {
        Value dict(interfaces, g_variant_unref);
        Value modem(g_variant_lookup_value(dict.get(), Modem, G_VARIANT_TYPE_VARDICT), g_variant_unref);
        if (!modem) continue;
        Check(modem_.empty() && ObjectPath(path, "/org/freedesktop/ModemManager1/Modem/"));
        modem_ = path;
    }
    Check(!modem_.empty());
}

int Client::State(const Value& modem) {
    return g_variant_get_int32(Field(modem, "State", "i").get());
}

Client::Paths Client::Bearers() const {
    auto list = Call(modem_.c_str(), Modem, "ListBearers", nullptr, "(ao)");
    Paths paths;
    GVariantIter iter;
    g_variant_iter_init(&iter, list.get());
    const char* path;
    while (g_variant_iter_next(&iter, "&o", &path)) {
        Check(ObjectPath(path, "/org/freedesktop/ModemManager1/Bearer/") &&
              paths.emplace(path).second);
    }
    return paths;
}

void Client::SelectModem(bool requireNetwork) {
    modem_.clear();
    owner_ = Owner();
    Check(g_dbus_is_unique_name(owner_.c_str()) && Credential("GetConnectionUnixUser") == geteuid());
    FindModem();
    if (requireNetwork) network_ = RegisteredNetwork(Properties(modem_, Gpp));
}

std::string Client::UnlockedSim(const Value& props) {
    auto sim = Field(props, "Sim", "o");
    auto path = g_variant_get_string(sim.get(), nullptr);
    Check(ObjectPath(path, "/org/freedesktop/ModemManager1/SIM/") &&
          Number(props, "UnlockRequired") == 1); // MM_MODEM_LOCK_NONE
    return path;
}

} // namespace imsd::mm
