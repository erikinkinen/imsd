// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <gio/gio.h>

namespace imsd::mm {

inline constexpr char Service[] = "org.freedesktop.ModemManager1";
inline constexpr char Root[] = "/org/freedesktop/ModemManager1";
inline constexpr char Modem[] = "org.freedesktop.ModemManager1.Modem";
inline constexpr char Sim[] = "org.freedesktop.ModemManager1.Sim";
inline constexpr char Gpp[] = "org.freedesktop.ModemManager1.Modem.Modem3gpp";
inline constexpr char Voice[] = "org.freedesktop.ModemManager1.Modem.Voice";
inline constexpr char Session[] = "org.freedesktop.ModemManager1.Bearer";

// Only an interrupted, established --wait-ready session can ask the
// service manager for a new discovery pass. Never replay a failed start.
inline constexpr int Rediscover = 75;
enum class Loss { None, Monitor, Provider, Bus };
enum class Release { Clean, Vanished, Incomplete };

bool MayRecover(bool waitReady, bool registered, bool held, bool stopping);

void Check(bool ok);

bool Digits(std::string_view value);

bool ObjectPath(std::string_view path, std::string_view prefix);

using Value = std::unique_ptr<GVariant, decltype(&g_variant_unref)>;
Value Field(const Value& dict, const char* key, const char* type);
std::string Text(const Value& dict, const char* key);

unsigned Number(const Value& dict, const char* key);
bool Flag(const Value& dict, const char* key);

// ModemManager omits unset profile fields. Check the type of every
// present field before deciding whether this is an ordinary data bearer.
unsigned ProfileNumber(const Value& props, const char* key);

struct Subscriber {
    std::string imsi, operatorId, equipment;
};

struct Network {
    std::string code;
    bool roaming{};
    bool operator==(const Network&) const = default;
};

Network RegisteredNetwork(const Value& reg);

// Pin D-Bus calls to the selected owner. A restarted manager can reuse
// object paths that used to belong to an entirely different subscription.
class Client {
protected:
    std::string owner_, modem_;
    Network network_;
    std::unique_ptr<GDBusConnection, decltype(&g_object_unref)> bus_{nullptr, g_object_unref};

    void OpenBus(GDBusConnection* connection);
    Value Call(const char* path, const char* iface, const char* method, GVariant* args,
               const char* reply, int timeout = 5) const;
    std::string Owner() const;
    bool HasOwner(const char* name) const;
    unsigned Credential(const char* method) const;
    Value Properties(const std::string& path, const char* iface) const;
    Value ManagedObjects() const;
    void FindModem();
    static int State(const Value& modem);
    using Paths = std::set<std::string>;
    Paths Bearers() const;
    void SelectModem(bool requireNetwork = true);
    static std::string UnlockedSim(const Value& props);
};

} // namespace imsd::mm
