// SPDX-License-Identifier: GPL-3.0-only
// Check wire types and failure boundaries without a system bus or SIM.
#include <cassert>
#include <gio/gio.h>
#include <sys/socket.h>
#include <unistd.h>

import std;
import Imsd;

#include "mtk/card.hpp"

namespace {
using namespace imsd::mtk_soc;
namespace mm = imsd::mm;

constexpr char Modem[] = "/org/freedesktop/ModemManager1/Modem/3";
constexpr char Sim[] = "/org/freedesktop/ModemManager1/SIM/4";
constexpr char Replacement[] = "/org/freedesktop/ModemManager1/SIM/5";

GDBusConnection* Endpoint(int fd) {
    auto sock = g_socket_new_from_fd(fd, nullptr);
    auto stream = g_socket_connection_factory_create_connection(sock);
    auto bus = g_dbus_connection_new_sync(G_IO_STREAM(stream), nullptr, G_DBUS_CONNECTION_FLAGS_NONE,
                                           nullptr, nullptr, nullptr);
    g_object_unref(stream);
    g_object_unref(sock);
    assert(bus);
    return bus;
}

enum class Outcome { Normal, Refused, Truncated, Invalid, Long, WrongType, WrongStatus, Swap, Restart };

struct Mock {
    std::atomic<bool> foreign{}, locked{}, swapped{}, restarted{};
    std::atomic<unsigned> probes{}, attempts{};
    std::atomic<Outcome> outcome{};

    GVariant* Reply(GDBusMessage* msg) {
        std::string_view method = g_dbus_message_get_member(msg);
        std::string_view dest = g_dbus_message_get_destination(msg);
        auto args = g_dbus_message_get_body(msg);
        if (method == "GetNameOwner") return g_variant_new("(s)", restarted ? ":1.43" : ":1.42");
        if (method == "GetConnectionUnixUser") {
            const char* owner;
            g_variant_get(args, "(&s)", &owner);
            assert(std::string_view(owner) == ":1.42");
            return g_variant_new("(u)", geteuid() + unsigned(foreign));
        }
        assert(dest == ":1.42");
        if (method == "GetManagedObjects")
            return g_variant_new_parsed("({%o: {%s: @a{sv} {}}},)", Modem, mm::Modem);
        assert(std::string_view(g_dbus_message_get_path(msg)) == Modem);
        if (method == "GetAll") {
            const char* iface;
            g_variant_get(args, "(&s)", &iface);
            assert(std::string_view(iface) == mm::Modem);
            return g_variant_new_parsed("({'Plugin': <'mtk-soc'>, 'Drivers': <['mt6763-md1']>,"
                " 'Sim': <%o>, 'UnlockRequired': <%u>},)", swapped ? Replacement : Sim, locked ? 2u : 1u);
        }
        assert(std::string_view(g_dbus_message_get_interface(msg)) == MtkIms);
        const char* sim;
        g_variant_get_child(args, 0, "&o", &sim);
        assert(std::string_view(sim) == Sim);
        if (method == "ProbeSim") {
            assert(g_variant_is_of_type(args, G_VARIANT_TYPE("(o)")));
            ++probes;
            return outcome == Outcome::Refused ? nullptr : g_variant_new("()");
        }
        assert(method == "Authenticate" && g_variant_is_of_type(args, G_VARIANT_TYPE("(oayay)")));
        ++attempts;
        for (unsigned index = 1; index <= 2; ++index) {
            mm::Value value(g_variant_get_child_value(args, index), g_variant_unref);
            gsize len{};
            auto data = static_cast<const guint8*>(g_variant_get_fixed_array(value.get(), &len, 1));
            assert(len == 16 && std::all_of(data, data + len, [index](auto byte) { return byte == index; }));
        }
        std::vector<std::uint8_t> sample{0xdb, 8};
        sample.insert(sample.end(), 8, 0);
        for (int i = 0; i < 2; ++i) {
            sample.push_back(16);
            sample.insert(sample.end(), 16, 0);
        }
        sample.insert(sample.end(), {0x90, 0});
        switch (outcome.load()) {
            case Outcome::Normal: break;
            case Outcome::Refused: return nullptr;
            case Outcome::Truncated: sample.resize(1); break;
            case Outcome::Invalid: sample = {0xdc, 0x90, 0}; break;
            case Outcome::Long: sample.insert(sample.begin(), 300, 0); break;
            case Outcome::WrongType: return g_variant_new("(s)", "malformed");
            case Outcome::WrongStatus: sample.back() = 1; break;
            case Outcome::Swap: swapped = true; break;
            case Outcome::Restart: restarted = true; break;
        }
        return g_variant_new("(@ay)", g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, sample.data(), sample.size(), 1));
    }

    static GDBusMessage* Dispatch(GDBusConnection* bus, GDBusMessage* message, gboolean incoming, gpointer user) {
        if (!incoming || g_dbus_message_get_message_type(message) != G_DBUS_MESSAGE_TYPE_METHOD_CALL) return message;
        auto body = static_cast<Mock*>(user)->Reply(message);
        auto reply = body ? g_dbus_message_new_method_reply(message) :
                            g_dbus_message_new_method_error_literal(message, "org.example.Failed", "mock error");
        if (body) g_dbus_message_set_body(reply, body);
        assert(g_dbus_connection_send_message(bus, reply, G_DBUS_SEND_MESSAGE_FLAGS_NONE, nullptr, nullptr));
        g_object_unref(reply);
        g_object_unref(message);
        return nullptr;
    }
};
} // namespace

int main() {
    int pair[2];
    assert(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) == 0);
    auto client = Endpoint(pair[0]), server = Endpoint(pair[1]);
    Mock mock;
    auto filter = g_dbus_connection_add_filter(server, Mock::Dispatch, &mock, nullptr);
    std::array<std::uint8_t, 16> rand{}, autn{};
    rand.fill(1);
    autn.fill(2);
    Card card;
    mock.foreign = true;
    assert(!card.Probe(client) && !mock.probes);
    mock.foreign = false;
    mock.locked = true;
    assert(!card.Probe(client) && !mock.probes);
    mock.locked = false;
    mock.outcome = Outcome::Refused;
    assert(!card.Probe(client) && mock.probes == 1 && !card.Authenticate(rand, autn));
    mock.outcome = Outcome::Normal;
    assert(card.Probe(client) && mock.probes == 2);
    assert(!card.Authenticate({}, autn) && !card.Authenticate(rand, {}));
    for (auto flag : {&mock.locked, &mock.swapped, &mock.foreign, &mock.restarted}) {
        *flag = true;
        assert(!card.Authenticate(rand, autn));
        *flag = false;
    }
    assert(!mock.attempts);
    auto answer = card.Authenticate(rand, autn);
    assert(answer && answer->res.size() == 8 && answer->ck.size() == 16 && answer->ik.size() == 16);
    unsigned attempts = 1;
    for (auto invalid : {Outcome::Refused, Outcome::Truncated, Outcome::Invalid, Outcome::Long,
                         Outcome::WrongType, Outcome::WrongStatus, Outcome::Swap, Outcome::Restart}) {
        mock.outcome = invalid;
        assert(!card.Authenticate(rand, autn) && mock.attempts == ++attempts && mock.probes == 2);
        mock.swapped = false;
    }
    g_dbus_connection_remove_filter(server, filter);
    g_dbus_connection_close_sync(server, nullptr, nullptr);
    g_dbus_connection_close_sync(client, nullptr, nullptr);
    g_object_unref(server);
    g_object_unref(client);
    std::puts("PASS private GDBus USIM probe, authentication, identity changes and malformed replies");
}
