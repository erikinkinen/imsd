// SPDX-License-Identifier: GPL-3.0-only
// Run with a private bus (dbus-run-session). Never use a phone's system bus.
#include <gio/gio.h>
import std;
import Imsd;
#include "mm/ims-provider.hpp"

namespace {
using namespace imsd::provider;
constexpr char Modem[] = "/org/freedesktop/ModemManager1/Modem/7";
using Connection = std::unique_ptr<GDBusConnection, decltype(&g_object_unref)>;
using Variant = std::unique_ptr<GVariant, decltype(&g_variant_unref)>;

void Check(bool ok, const char* message) {
    if (!ok) throw std::logic_error(message);
}

struct FakeEngine : VoiceControl {
    bool ready = false;
    std::vector<std::string> log;
    bool VoiceAvailable() const override { return ready; }
    bool Emergency(std::string_view number) const override { return number == "55555"; }
    std::string DialRegistered(const std::string& number) override { log.push_back("Dial " + number); return "call-1"; }
    void Accept(const std::string& uni) override { log.push_back("Accept " + uni); }
    void HangUp(const std::string& uni) override { log.push_back("HangUp " + uni); }
    void SetHeld(const std::string& uni, bool held) override { log.push_back((held ? "Hold " : "Resume ") + uni); }
    void SendDtmf(const std::string& uni, const std::string& tones) override { log.push_back("SendDtmf " + uni + " " + tones); }
};

Connection Connect(const char* address) {
    auto flags = GDBusConnectionFlags(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT | G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION);
    auto* bus = g_dbus_connection_new_for_address_sync(address, flags, nullptr, nullptr, nullptr);
    Check(bus, "connect to private bus");
    return {bus, g_object_unref};
}

bool NameRequest(const Connection& client, const char* method, GVariant* args) {
    Variant answer(g_dbus_connection_call_sync(client.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", method, args, nullptr, G_DBUS_CALL_FLAGS_NONE, 2000, nullptr, nullptr), g_variant_unref);
    Check(bool(answer), method);
    if (std::string_view(method) == "NameHasOwner") {
        gboolean owned;
        g_variant_get(answer.get(), "(b)", &owned);
        return owned;
    }
    guint value;
    g_variant_get(answer.get(), "(u)", &value);
    return value == 1;
}

template<class Predicate>
void Wait(Predicate done) {
    auto until = g_get_monotonic_time() + 3000000;
    while (!done()) {
        Check(g_get_monotonic_time() < until, "private bus timeout");
        while (g_main_context_iteration(nullptr, FALSE)) {}
        g_usleep(1000);
    }
}

Variant Invoke(const Connection& client, const char* method, GVariant* args = nullptr,
               const char* expected = nullptr, const char* dest = Name) {
    struct Result { GVariant* value{}; GError* error{}; } result;
    g_dbus_connection_call(client.get(), dest, Path, Name, method, args, nullptr,
        G_DBUS_CALL_FLAGS_NO_AUTO_START, 2000, nullptr,
        [](GObject* source, GAsyncResult* res, gpointer data) {
            auto& out = *static_cast<Result*>(data);
            out.value = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), res, &out.error);
        }, &result);
    Wait([&] { return result.value || result.error; });
    if (expected) {
        char* remote = result.error ? g_dbus_error_get_remote_error(result.error) : nullptr;
        Check(remote && std::string_view(remote) == expected, method);
        g_free(remote);
        g_clear_error(&result.error);
    } else Check(result.value, result.error ? result.error->message : method);
    return {result.value, g_variant_unref};
}

void Status(const Connection& manager, bool ready) {
    auto status = Invoke(manager, "GetStatus");
    Variant dict(g_variant_get_child_value(status.get(), 0), g_variant_unref);
    const char* modem;
    gboolean registered;
    Check(g_variant_n_children(dict.get()) == 2 && g_variant_lookup(dict.get(), "modem", "&o", &modem) &&
          std::string_view(modem) == Modem && g_variant_lookup(dict.get(), "registered", "b", &registered) &&
          registered == ready, "status for the selected modem only");
}

void Snapshot(const Connection& manager, const imsd::CallInfo* expected) {
    auto calls = Invoke(manager, "GetCalls");
    Variant list(g_variant_get_child_value(calls.get(), 0), g_variant_unref);
    Check(g_variant_n_children(list.get()) == (expected ? 1u : 0u), "call count");
    if (!expected) return;
    Variant row(g_variant_get_child_value(list.get(), 0), g_variant_unref);
    auto field = [&](const char* key, const std::string& value) {
        const char* actual;
        Check(g_variant_lookup(row.get(), key, "&s", &actual) && value == actual, key);
    };
    field("uni", expected->uni);
    field("number", expected->number);
    field("direction", expected->direction);
    field("state", expected->state);
    field("reason", expected->reason);
}
} // namespace

int main() {
    Check(GrantDeadline(30, 120, 600) == 150 && GrantDeadline(30, 0, 600) == 0,
          "the latest grant, including a withdrawal, wins");
    Check(GrantDeadline(30, std::nullopt, 600) == 630 && GrantDeadline(30, std::nullopt, 0) == 3630,
          "no explicit expiry follows the refresh rule");
    auto* address = std::getenv("IMSD_TEST_BUS_ADDRESS");
    Check(address && *address, "set IMSD_TEST_BUS_ADDRESS to a private bus address");
    auto server = Connect(address), manager = Connect(address), other = Connect(address);
    auto claim = [] { return g_variant_new("(su)", Manager, 4u); };
    auto owned = [&] { return NameRequest(server, "NameHasOwner", g_variant_new("(s)", Name)); };
    Check(NameRequest(manager, "RequestName", claim()), "claim ModemManager");
    FakeEngine engine;
    std::map<std::string, imsd::CallInfo> calls;
    bool lost = false;
    auto provider = std::make_shared<Provider>(engine, calls, Modem,
        g_dbus_connection_get_unique_name(manager.get()), [&] { lost = true; });
    provider->Start(server.get());
    Wait(owned);
    unsigned changes = 0;
    guint subscription = g_dbus_connection_signal_subscribe(manager.get(), nullptr, Name, "Changed", Path,
        nullptr, G_DBUS_SIGNAL_FLAGS_NONE, [](GDBusConnection*, const char*, const char*, const char*, const char*,
        GVariant* args, gpointer data) {
            Check(g_variant_is_of_type(args, G_VARIANT_TYPE_UNIT), "Changed has no payload");
            ++*static_cast<unsigned*>(data);
        }, &changes, nullptr);

    constexpr char denied[] = "org.freedesktop.DBus.Error.AccessDenied";
    constexpr char failed[] = "org.freedesktop.DBus.Error.Failed";
    constexpr char invalid[] = "org.freedesktop.DBus.Error.InvalidArgs";
    auto one = [](const char* value) { return g_variant_new("(s)", value); };
    auto tones = [](const char* value) { return g_variant_new("(ss)", "call-2", value); };
    Invoke(other, "GetStatus", nullptr, denied);
    Invoke(other, "GetCalls", nullptr, denied, g_dbus_connection_get_unique_name(server.get()));
    Invoke(other, "Accept", one("call-1"), denied);
    Invoke(other, "HangUp", one("call-1"), denied);
    auto hold = [](bool held) { return g_variant_new("(sb)", "call-2", held); };
    Invoke(other, "SetHeld", hold(true), denied);
    Invoke(other, "SendDtmf", tones("2"), denied);
    Status(manager, false);
    Snapshot(manager, nullptr);
    Invoke(manager, "Dial", one("+123456789"), failed);
    engine.ready = true;
    provider->Changed();
    Wait([&] { return changes == 1; });
    Status(manager, true);
    Invoke(other, "Dial", one("+123456789"), denied);
    for (auto number : {"", "112", "55555", "+1234", "1234567890123456", "*123#", "1+2345", "12345\r\n"})
        Invoke(manager, "Dial", one(number), invalid);
    Check(engine.log.empty(), "no command before a valid dial");
    auto reply = Invoke(manager, "Dial", one("+123456789"));
    const char* uni;
    g_variant_get(reply.get(), "(&s)", &uni);
    Check(std::string_view(uni) == "call-1", "dial token");
    imsd::CallInfo outgoing{uni, "+123456789", "dialing", "outgoing"};
    Snapshot(manager, &outgoing);
    Invoke(manager, "Dial", one("12345"), failed);
    Invoke(manager, "HangUp", one("wrong"), failed);
    Invoke(manager, "Accept", one(uni), failed);
    Invoke(manager, "HangUp", one(uni));
    outgoing.state = "ringing";
    calls[uni] = outgoing;
    provider->Changed();
    Snapshot(manager, &outgoing);
    calls.clear();
    provider->Changed();
    Snapshot(manager, nullptr);

    auto& incoming = calls["call-2"];
    incoming = {"call-2", "12345", "incoming", "incoming", 0, 0, "incoming"};
    provider->Changed();
    Snapshot(manager, &incoming);
    Invoke(manager, "SendDtmf", tones("1"), failed);
    Invoke(manager, "SetHeld", hold(true), failed);
    Invoke(manager, "Accept", one("call-2"));
    incoming.state = "active";
    incoming.reason = "accepted";
    engine.ready = false;
    provider->Changed();
    Status(manager, false);
    Snapshot(manager, &incoming);
    Invoke(manager, "SendDtmf", tones(""), invalid);
    Invoke(manager, "SendDtmf", tones("19X"), invalid);
    Invoke(manager, "SendDtmf", tones(std::string(129, '1').c_str()), invalid);
    Invoke(manager, "SendDtmf", tones("1a*#"));
    Invoke(manager, "SetHeld", hold(false), failed);
    Invoke(manager, "SetHeld", hold(true));
    Invoke(manager, "SetHeld", hold(true), failed);
    Invoke(manager, "SendDtmf", tones("2"), failed);
    Snapshot(manager, &incoming);
    auto view = incoming;
    auto result = [&](const char* state, const char* reason) {
        Check(provider->HoldResult(incoming.uni, state, reason), "provider hold event");
        view.state = state;
        view.reason = reason;
        Snapshot(manager, &view);
        Check(incoming.state == "active" && incoming.reason == "accepted", "IMS1 vocabulary unchanged");
    };
    result("active", "hold-failed");
    Invoke(manager, "SetHeld", hold(true));
    Snapshot(manager, &incoming);
    result("held", "held");
    Invoke(manager, "SetHeld", hold(true), failed);
    Invoke(manager, "SendDtmf", tones("2"), failed);
    Invoke(manager, "SetHeld", hold(false));
    result("held", "resume-failed");
    Invoke(manager, "SetHeld", hold(false));
    view.reason = "held";
    Snapshot(manager, &view);
    result("active", "resumed");
    Invoke(manager, "SendDtmf", tones("2"));
    Invoke(manager, "HangUp", one("call-2"));
    incoming.state = "terminated";
    incoming.reason = "local-hangup";
    provider->Changed();
    Snapshot(manager, &incoming);
    Invoke(manager, "HangUp", one("call-2"), failed);
    Check(engine.log == std::vector<std::string>{"Dial +123456789", "HangUp call-1", "Accept call-2",
          "SendDtmf call-2 1a*#", "Hold call-2", "Hold call-2", "Resume call-2", "Resume call-2",
          "SendDtmf call-2 2", "HangUp call-2"}, "only valid commands reach the engine");
    Check(changes == 11, "invalidation on each change");

    Check(NameRequest(manager, "ReleaseName", one(Manager)), "release ModemManager");
    Check(NameRequest(other, "RequestName", claim()), "replace ModemManager");
    Wait([&] { return lost; });
    Wait([&] { return !owned(); });
    provider.reset();
    lost = false;
    provider = std::make_shared<Provider>(engine, calls, Modem,
        g_dbus_connection_get_unique_name(manager.get()), [&] { lost = true; });
    provider->Start(server.get());
    Wait([&] { return lost; });
    Check(!owned(), "a replacement manager cannot inherit the binding");
    provider.reset();
    g_dbus_connection_signal_unsubscribe(manager.get(), subscription);
    std::puts("PASS private bus IMS provider authorization, commands, snapshots, notifications and owner loss");
}
