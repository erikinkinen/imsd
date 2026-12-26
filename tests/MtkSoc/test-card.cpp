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
constexpr char Channel[] = "/org/freedesktop/ModemManager1/SIM/4/Channel/123";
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

enum class Outcome {
    Normal, Denied, BadPath, BadSession, BadSelection, SwapOnOpen, Refused, Truncated, Invalid,
    Long, WrongType, WrongStatus, Swap, Restart, Partial, Corrected, DirectCorrection, Endless,
    Overflow, SwapOnResponse, CloseFailed, ShortKey, SelectionResponse, WithKc, BadTail
};

struct Mock {
    std::atomic<bool> foreign{}, locked{}, swapped{}, restarted{};
    std::atomic<unsigned> opens{}, closes{}, probes{}, attempts{}, responses{};
    bool open{};
    std::vector<std::uint8_t> pending;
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
        auto path = std::string_view(g_dbus_message_get_path(msg));
        if (method == "GetAll") {
            assert(path == Modem);
            const char* iface;
            g_variant_get(args, "(&s)", &iface);
            assert(std::string_view(iface) == mm::Modem);
            return g_variant_new_parsed("({'Plugin': <'mtk-soc'>, 'Drivers': <['mt6763-md1']>,"
                " 'Sim': <%o>, 'UnlockRequired': <%u>},)", swapped ? Replacement : Sim, locked ? 2u : 1u);
        }
        auto iface = std::string_view(g_dbus_message_get_interface(msg));
        if (method == "OpenChannel") {
            assert(path == Sim && iface == Uicc && !open);
            assert(g_variant_is_of_type(args, G_VARIANT_TYPE("(ayyu)")));
            mm::Value aid(g_variant_get_child_value(args, 0), g_variant_unref);
            guint8 p2;
            guint timeout;
            g_variant_get_child(args, 1, "y", &p2);
            g_variant_get_child(args, 2, "u", &timeout);
            assert(!g_variant_n_children(aid.get()) && p2 == 0x0c && !timeout);
            ++opens;
            if (outcome == Outcome::Denied) return nullptr;
            open = outcome != Outcome::BadPath;
            if (outcome == Outcome::SwapOnOpen) swapped = true;
            if (outcome == Outcome::SelectionResponse)
                return g_variant_new_parsed("(%o, byte 7, [byte 0x61, 2])", Channel);
            return g_variant_new_parsed("(%o, %y, [%y, byte 0])",
                open ? Channel : "/org/freedesktop/ModemManager1/SIM/5/Channel/123",
                outcome == Outcome::BadSession ? 20 : 19, outcome == Outcome::BadSelection ? 0x6a : 0x90);
        }
        assert(open && path == Channel && iface == UiccChannel);
        if (method == "Close") {
            assert(!args);
            ++closes;
            open = false;
            pending.clear();
            return outcome == Outcome::CloseFailed ? nullptr : g_variant_new("()");
        }
        assert(method == "SendApdu" && g_variant_is_of_type(args, G_VARIANT_TYPE("(ay)")));
        mm::Value value(g_variant_get_child_value(args, 0), g_variant_unref);
        gsize len{};
        auto data = static_cast<const guint8*>(g_variant_get_fixed_array(value.get(), &len, 1));
        assert(len >= 2 && data[0] == 0);
        auto answer = [](const std::vector<std::uint8_t>& bytes) {
            return g_variant_new("(@ay)", g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, bytes.data(), bytes.size(), 1));
        };
        if (data[1] == 0xa4) {
            constexpr guint8 select[]{0, 0xa4, 0, 0x0c, 2, 0x6f, 0x38};
            assert(std::equal(data, data + len, std::begin(select), std::end(select)));
            ++probes;
            return outcome == Outcome::Refused ? nullptr : answer({0x90, 0});
        }
        if (data[1] == 0xc0) {
            ++responses;
            assert(len == 5 && data[2] == 0 && data[3] == 0);
            if (outcome == Outcome::SelectionResponse) {
                assert(data[4] == 2);
                return answer({1, 2, 0x90, 0});
            }
            if (outcome == Outcome::Endless) return answer({0x61, 0});
            if (outcome == Outcome::Overflow) return answer({0, 0x90, 0});
            if (outcome == Outcome::Corrected && data[4] == 0)
                return answer({0x6c, static_cast<guint8>(pending.size() - 2)});
            assert(!pending.empty() && data[4] == pending.size() - 2);
            return answer(pending);
        }
        ++attempts;
        constexpr guint8 header[]{0, 0x88, 0, 0x81, 34, 16};
        assert(len == 39 && std::equal(std::begin(header), std::end(header), data));
        assert(std::all_of(data + 6, data + 22, [](auto byte) { return byte == 1; }) && data[22] == 16);
        assert(std::all_of(data + 23, data + len, [](auto byte) { return byte == 2; }));
        std::vector<std::uint8_t> sample{0xdb, 8};
        sample.insert(sample.end(), 8, 0);
        for (int i = 0; i < 2; ++i) {
            sample.push_back(16);
            sample.insert(sample.end(), 16, 0);
        }
        sample.insert(sample.end(), {0x90, 0});
        switch (outcome.load()) {
            case Outcome::Normal: case Outcome::CloseFailed: case Outcome::SelectionResponse: break;
            case Outcome::WithKc:
                sample.insert(sample.end() - 2, {8, 0, 0, 0, 0, 0, 0, 0, 0});
                break;
            case Outcome::BadTail: sample.insert(sample.end() - 2, 1); break;
            case Outcome::Partial:
                pending.assign(sample.begin() + 8, sample.end());
                sample.resize(8);
                sample.insert(sample.end(), {0x61, static_cast<guint8>(pending.size() - 2)});
                break;
            case Outcome::Corrected: pending = sample; return answer({0x9f, 0});
            case Outcome::DirectCorrection: return answer({0x6c, 0});
            case Outcome::Endless: return answer({0x61, 0});
            case Outcome::Overflow: sample.assign(256, 0); sample.insert(sample.end(), {0x61, 1}); break;
            case Outcome::SwapOnResponse: swapped = true; return answer({0x61, 2});
            case Outcome::ShortKey: sample = {0xdb, 4, 0, 0, 0, 0, 1, 0, 1, 0, 0x90, 0}; break;
            case Outcome::Refused: return nullptr;
            case Outcome::Truncated: sample.resize(1); break;
            case Outcome::Invalid: sample = {0xdc, 0x90, 0}; break;
            case Outcome::Long: sample.insert(sample.begin(), 300, 0); break;
            case Outcome::WrongType: return g_variant_new("(s)", "malformed");
            case Outcome::WrongStatus: sample.back() = 1; break;
            case Outcome::Swap: swapped = true; break;
            case Outcome::Restart: restarted = true; break;
            default: assert(false);
        }
        return answer(sample);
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
    assert(!mock.opens);
    for (auto invalid : {Outcome::Denied, Outcome::BadPath, Outcome::BadSession,
                         Outcome::BadSelection, Outcome::SwapOnOpen}) {
        mock.outcome = invalid;
        assert(!card.Probe(client) && !mock.probes);
        mock.swapped = false;
    }
    assert(mock.opens == 5 && mock.closes == 3);
    mock.outcome = Outcome::Refused;
    assert(!card.Probe(client) && mock.probes == 1 && !card.Authenticate(rand, autn));
    mock.outcome = Outcome::SelectionResponse;
    assert(card.Probe(client) && mock.probes == 2 && mock.responses == 1);
    assert(!card.Authenticate({}, autn) && !card.Authenticate(rand, {}));
    for (auto flag : {&mock.locked, &mock.swapped, &mock.foreign, &mock.restarted}) {
        *flag = true;
        assert(!card.Authenticate(rand, autn));
        *flag = false;
    }
    assert(!mock.attempts);
    unsigned attempts = 0;
    for (auto valid : {Outcome::Normal, Outcome::Partial, Outcome::Corrected, Outcome::WithKc}) {
        mock.outcome = valid;
        auto answer = card.Authenticate(rand, autn);
        assert(answer && answer->res.size() == 8 && answer->ck.size() == 16 && answer->ik.size() == 16);
        assert(mock.attempts == ++attempts && mock.closes == mock.opens - 2);
    }
    assert(mock.responses == 4);
    for (auto invalid : {Outcome::Refused, Outcome::Truncated, Outcome::Invalid, Outcome::Long,
                         Outcome::WrongType, Outcome::WrongStatus, Outcome::Swap, Outcome::Restart,
                         Outcome::DirectCorrection, Outcome::Endless, Outcome::Overflow, Outcome::SwapOnResponse,
                         Outcome::ShortKey, Outcome::BadTail, Outcome::CloseFailed}) {
        mock.outcome = invalid;
        assert(!card.Authenticate(rand, autn) && mock.attempts == ++attempts && mock.probes == 2);
        assert(mock.closes == mock.opens - 2);
        mock.swapped = mock.restarted = false;
    }
    assert(mock.responses == 9);
    g_dbus_connection_remove_filter(server, filter);
    g_dbus_connection_close_sync(server, nullptr, nullptr);
    g_dbus_connection_close_sync(client, nullptr, nullptr);
    g_object_unref(server);
    g_object_unref(client);
    std::puts("PASS UICC ownership, probe, partial responses, bounded GET RESPONSE, single AUTHENTICATE and close");
}
