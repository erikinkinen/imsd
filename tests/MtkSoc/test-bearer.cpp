// SPDX-License-Identifier: GPL-3.0-only
// Exercise the real ModemManager calls on private GDBus connections.
// Only the optional discovery cases require a private bus daemon.
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

import std;
import Imsd;

#include "mtk/backend.hpp"

namespace {
using namespace imsd::mtk_soc;

void Check(bool ok, const char* message) {
    if (!ok) throw std::logic_error(message);
}
template<typename F>
void Refused(F action) {
    try { action(); }
    catch (const std::runtime_error&) { return; }
    catch (const std::out_of_range&) { return; }
    throw std::logic_error("accepted an invalid bearer operation");
}

struct Temp {
    char dir[64] = "/tmp/imsd-bearer-XXXXXX";
    Temp() { Check(mkdtemp(dir) != nullptr, "mkdtemp"); }
    ~Temp() { std::filesystem::remove_all(dir); }
    std::string Path(const std::string& name) const { return std::string(dir) + "/" + name; }
    void Put(const std::string& name, const std::string& data) const {
        auto path = Path(name);
        std::ofstream(path) << data;
        Check(chmod(path.c_str(), 0600) == 0, "private file");
    }
};

constexpr char Path[] = "/org/freedesktop/ModemManager1/Bearer/7";

std::string ReadMarker(const std::string& path) {
    struct stat st{};
    Check(lstat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
          (st.st_mode & 07777) == 0600, "private marker");
    std::ifstream file(path);
    std::string value;
    std::getline(file, value);
    return value;
}

std::string Set(std::string s, std::string_view from, std::string_view to) {
    return s.replace(s.find(from), from.size(), to);
}

GVariant* Proxies(std::initializer_list<const char*> servers = {"2001:db8::2", "2001:db8::3"}) {
    GVariantBuilder list;
    g_variant_builder_init(&list, G_VARIANT_TYPE("as"));
    for (auto server : servers) g_variant_builder_add(&list, "s", server);
    return g_variant_builder_end(&list);
}

GVariant* BearerProperties(bool connected, const char* local = "fe80::4", unsigned method = 3,
                           unsigned prefix = 64, bool roaming = false, GVariant* proxies = Proxies(),
                           const char* device = Device, bool suspended = false) {
    auto ip = g_variant_new_parsed("{'method': <%u>, 'prefix': <%u>, 'address': <%s>}", method, prefix, local);
    mm::Value value(ip, g_variant_unref);
    GVariantDict config;
    g_variant_dict_init(&config, ip);
    if (proxies) g_variant_dict_insert_value(&config, "pcscf", proxies);
    return g_variant_new_parsed(
        "{'Connected': <%b>, 'Interface': <%s>, 'BearerType': <uint32 1>, 'Suspended': <%b>,"
        " 'Multiplexed': <false>, 'DisconnectRequest': <false>,"
        " 'Properties': <{'apn-type': <uint32 4>, 'apn': <'ims'>, 'ip-type': <uint32 4>, 'allow-roaming': <%b>}>,"
        " 'Ip6Config': <%*>}",
        connected, connected ? device : "", suspended, roaming, g_variant_dict_end(&config));
}

enum class Data {
    Missing, Idle, Active, Untyped, Shared, Mms, IdleMms, Reserved, Unknown, WrongFamily,
    WrongPort, Suspended, BadAddress, StalePort, StaleAddress, BadType
};

bool Online(Data data) {
    return data != Data::Missing && data != Data::Idle && data != Data::IdleMms &&
           data != Data::StalePort && data != Data::StaleAddress;
}

GVariant* DataProperties(Data data) {
    bool up = Online(data);
    bool mms = data == Data::Mms || data == Data::IdleMms;
    auto apn = data == Data::Reserved ? "ImS.mnc001.mcc001.gprs" : mms ? "test.messaging" : "test.data";
    unsigned type = mms ? 8u : data == Data::Shared ? 10u : data == Data::Unknown ? 32u : 2u;
    auto props = data == Data::Untyped ?
        g_variant_new_parsed("{'apn': <'test'>, 'profile-id': <int32 -1>}") :
        g_variant_new_parsed("{'apn': <%s>, 'profile-id': <int32 -1>, 'apn-type': <%*>, 'ip-type': <%u>}",
            apn, data == Data::BadType ? g_variant_new_string("default") : g_variant_new_uint32(type),
            data == Data::WrongFamily ? 2u : 1u);
    auto ip = up ? g_variant_new_parsed("{'method': <uint32 2>, 'prefix': <uint32 32>, 'address': <%s>}",
                                   data == Data::BadAddress ? "0.0.0.0" : "192.0.2.3") :
               data == Data::StaleAddress ?
                   g_variant_new_parsed("{'method': <uint32 0>, 'address': <'192.0.2.3'>}") :
                   g_variant_new_parsed("{'method': <uint32 0>}");
    return g_variant_new_parsed(
        "{'Connected': <%b>, 'Interface': <%s>, 'Properties': <%*>, 'BearerType': <uint32 1>,"
        " 'ProfileId': <%i>, 'Suspended': <%b>, 'Multiplexed': <false>, 'DisconnectRequest': <false>,"
        " 'Ip4Config': <%*>, 'Ip6Config': <{'method': <uint32 0>}>}",
        up, data == Data::WrongPort ? "ccmni-ims0" : up || data == Data::StalePort ? "ccmni0" : "",
        props, up ? 0 : -1, data == Data::Suspended, ip);
}

void HandoffTests() {
    auto parse = [](GVariant* props) {
        return ParseHandoff(mm::Value(g_variant_ref_sink(props), g_variant_unref), false);
    };
    Check(parse(BearerProperties(true)).servers ==
          std::vector<std::string>{"2001:db8::2", "2001:db8::3"}, "ordered discovery addresses");
    for (auto list : std::initializer_list<std::initializer_list<const char*>>{
             {}, {"2001:db8::2", "2001:db8::2"}, {"2001:db8::2", "2001:db8::3", "2001:db8::4"},
             {"fe80::4"}, {"2001:db8::2%eth0"}, {"2001:db8::3\nX=value"}, {""}})
        Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 64, false, Proxies(list))); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 64, false, nullptr)); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 64, false, g_variant_new_string("2001:db8::2"))); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 64, false, Proxies(), "ccmni0")); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 64, false, Proxies(), Device, true)); });
    Refused([&] { parse(BearerProperties(false)); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 64, true)); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 2)); });
    Refused([&] { parse(BearerProperties(true, "fe80::4", 3, 128)); });
    for (auto address : {"fe80::", "fe80:1234::4", "::4", "fe80::4%1", "2001:db8::4"})
        Refused([&] { parse(BearerProperties(true, address)); });
    Check(parse(BearerProperties(true, "2001:db8::4", 2, 128)).local == "2001:db8::4", "static PDN");
    Refused([&] { parse(BearerProperties(true, "2001:db8::4", 2, 64)); });
    Refused([&] { parse(BearerProperties(true, "2001:db8::2", 2, 128)); });
}

constexpr char Ready[] =
    "online=1 queued=0 sent=1 consumed=1 timed_out=0 invalid=0 usim=1 isim=0 pdn=0 partial=0 malformed=0 "
    "version=1 protocol=compatible activation=idle confirmations=0 aborts=0 activation_result=none "
    "indications=0 pdn_response=0 pdn_info=0 pdn_change=0 apn_lock=0\n";

using Connection = std::unique_ptr<GDBusConnection, decltype(&g_object_unref)>;
Connection EndPoint(int fd) {
    auto sock = g_socket_new_from_fd(fd, nullptr);
    auto stream = g_socket_connection_factory_create_connection(sock);
    Connection result(g_dbus_connection_new_sync(G_IO_STREAM(stream), nullptr, G_DBUS_CONNECTION_FLAGS_NONE,
                                                 nullptr, nullptr, nullptr), g_object_unref);
    g_object_unref(stream);
    g_object_unref(sock);
    Check(result != nullptr, "private GDBus connection");
    return result;
}

constexpr char Internet[] = "/org/freedesktop/ModemManager1/Bearer/3";
constexpr char Other[] = "/org/freedesktop/ModemManager1/Bearer/8";
constexpr char Modem[] = "/org/freedesktop/ModemManager1/Modem/1";
constexpr char Primary[] = "/org/freedesktop/ModemManager1/SIM/0";
constexpr char Replacement[] = "/org/freedesktop/ModemManager1/SIM/1";

// A real name owner and match rules on a test-only bus. The opt-in
// fixture below uses only a socket in the test working directory.
Connection PrivateBus() {
    auto flags = static_cast<GDBusConnectionFlags>(G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                                   G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION);
    Connection bus(g_dbus_connection_new_for_address_sync("unix:path=/proc/self/cwd/bus", flags, nullptr,
                                                          nullptr, nullptr), g_object_unref);
    Check(bus != nullptr, "private bus");
    return bus;
}

struct Mock {
    std::atomic<const char*> plugin{"mtk-soc"}, driver{"mt6763-md1"};
    std::atomic<const char*> port{"qrtr0"};
    std::atomic<unsigned> portType{6};
    std::atomic<bool> ambiguous{};
    Temp files;
    Connection client{nullptr, g_object_unref}, server{nullptr, g_object_unref};
    guint filter{};
    std::atomic<bool> created{}, connected{}, bad{};
    std::string channel;
    std::atomic<bool> changed{}, unavailable{}, releaseOnProbe{};
    std::function<bool()> onProbe;
    std::function<void()> onChallenge;
    std::atomic<unsigned> create{}, start{}, stop{}, remove{};
    std::atomic<bool> ownerChanged{}, foreign{}, active{}, emergency{}, nonLte{};
    std::atomic<unsigned> allowed{14}, packet{2}, attach{};
    std::atomic<bool> rejectAttach{}, swapOnAttach{}, releaseOnAttach{};
    std::atomic<const char*> operatorCode{"00101"};
    std::atomic<unsigned> registration{1};
    bool allowRoaming{};
    std::atomic<bool> refuse{}, changeOwner{}, malformed{}, stale{};

    std::atomic<unsigned> reads{}, lists{}, blockAt{};
    std::atomic<bool> missing{}, noSim{}, locked{}, occupied{}, wrongDriver{};
    std::atomic<bool> failInventory{}, failAccess{}, removeAfterList{}, failIntrospection{};
    std::atomic<bool> swapped{}, swapOnCreate{}, lockOnCreate{}, swapOnRead{};
    std::atomic<unsigned> simReads{}, primarySlot{}, challenges{};
    std::atomic<bool> wrongSlot{}, noSlots{}, autoGen93{};
    std::atomic<Data> data{Data::Missing}, other{Data::Missing};
    std::atomic<bool> duplicate{}, alias{}, replace{}, leak{}, race{}, inconsistent{};

    explicit Mock(bool bus = false) {
        if (bus) {
            client = PrivateBus();
            server = PrivateBus();
        } else {
            int fds[2];
            Check(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) == 0, "socketpair");
            client = EndPoint(fds[0]);
            server = EndPoint(fds[1]);
        }
        filter = g_dbus_connection_add_filter(server.get(), Dispatch, this, nullptr);
    }
    ~Mock() {
        g_dbus_connection_remove_filter(server.get(), filter);
        g_dbus_connection_close_sync(server.get(), nullptr, nullptr);
        g_dbus_connection_close_sync(client.get(), nullptr, nullptr);
    }
    imsd::mtk_soc::Runtime Runtime() const {
        return {files.dir, files.dir, client.get()};
    }

    static GDBusMessage* Dispatch(GDBusConnection* bus, GDBusMessage* message, gboolean incoming, gpointer user) {
        if (!incoming || g_dbus_message_get_message_type(message) != G_DBUS_MESSAGE_TYPE_METHOD_CALL) return message;
        auto& self = *static_cast<Mock*>(user);
        // Let GDBus itself handle the absent paths, including Introspect.
        auto path = std::string_view(g_dbus_message_get_path(message));
        if ((self.missing && path == Modem) ||
            (path == Path && !self.created && !self.occupied && !self.stale && !self.failIntrospection))
            return message;
        GDBusMessage* answer = nullptr;
        try {
            auto result = self.Reply(message);
            if (result) {
                answer = g_dbus_message_new_method_reply(message);
                g_dbus_message_set_body(answer, result);
            }
        } catch (const std::exception& e) { std::cerr << "mock " << e.what() << "\n"; self.bad = true; }
        if (!answer) answer = g_dbus_message_new_method_error_literal(message, "org.example.Failed", "mock error");
        if (!g_dbus_connection_send_message(bus, answer, G_DBUS_SEND_MESSAGE_FLAGS_NONE, nullptr, nullptr))
            self.bad = true;
        g_object_unref(answer);
        g_object_unref(message);
        return nullptr;
    }

    void DropName() {
        // Queue the transfer before replying, without blocking the filter thread.
        g_dbus_connection_call(server.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus",
            "org.freedesktop.DBus", "ReleaseName", g_variant_new("(s)", mm::Service),
            nullptr, G_DBUS_CALL_FLAGS_NO_AUTO_START, 1000, nullptr, nullptr, nullptr);
    }

    GVariant* Reply(GDBusMessage* msg) {
        std::string_view method = g_dbus_message_get_member(msg);
        std::string_view path = g_dbus_message_get_path(msg);
        auto args = g_dbus_message_get_body(msg);
        if (method == "GetNameOwner") return g_variant_new("(s)", ownerChanged ? ":1.8" : ":1.7");
        if (method == "GetConnectionUnixUser") return g_variant_new("(u)", geteuid() + unsigned(foreign));
        auto unique = g_dbus_connection_get_unique_name(server.get());
        Check(std::string_view(g_dbus_message_get_destination(msg)) == (unique ? unique : ":1.7"),
              "operation escaped pinned owner");
        if (method == "GetManagedObjects") {
            ++reads;
            if (failInventory) return nullptr;
            if (missing) return g_variant_new_parsed("(@a{oa{sa{sv}}} {},)");
            if (ambiguous) return g_variant_new_parsed("({%o: {%s: @a{sv} {}}, %o: {%s: @a{sv} {}}},)",
                Modem, mm::Modem, "/org/freedesktop/ModemManager1/Modem/97", mm::Modem);
            return g_variant_new_parsed("({%o: {%s: @a{sv} {}}},)", Modem, mm::Modem);
        }
        if (method == "Introspect") {
            Check(path == Path, "unexpected introspection");
            if (failIntrospection) return nullptr;
            return g_variant_new("(s)", "<node><interface name='org.freedesktop.ModemManager1.Bearer'/></node>");
        }
        if (failAccess && (path == Modem || path == Path)) return nullptr;
        auto iface = std::string_view(g_dbus_message_get_interface(msg));
        if (method == "OpenChannel") {
            Check(!unavailable && !locked && !noSim && path == (swapped ? Replacement : Primary) &&
                  iface == Uicc && channel.empty() && g_variant_is_of_type(args, G_VARIANT_TYPE("(ayyu)")),
                  "wrong USIM");
            channel = std::string(path) + "/Channel/7";
            return g_variant_new_parsed("(%o, byte 7, [byte 0x90, 0])", channel.c_str());
        }
        if (method == "Close") {
            Check(path == channel && iface == UiccChannel && !args, "wrong channel close");
            channel.clear();
            return g_variant_new("()");
        }
        if (method == "SendApdu") {
            Check(path == channel && iface == UiccChannel && g_variant_is_of_type(args, G_VARIANT_TYPE("(ay)")),
                  "wrong channel");
            mm::Value value(g_variant_get_child_value(args, 0), g_variant_unref);
            gsize len{};
            auto data = static_cast<const guint8*>(g_variant_get_fixed_array(value.get(), &len, 1));
            Check(len >= 2 && !data[0], "APDU channel");
            if (data[1] == 0x88) {
                Check(connected && ++challenges == 1, "repeated or unbound USIM request");
                if (!onChallenge) return nullptr; // No retry on an ambiguous failure.
                onChallenge();
                guint8 response[46]{0xdb, 8};
                response[10] = response[27] = 16;
                response[44] = 0x90;
                return g_variant_new("(@ay)", g_variant_new_fixed_array(G_VARIANT_TYPE_BYTE, response,
                                                                         sizeof response, 1));
            }
            Check(data[1] == 0xa4, "expected SELECT");
            if (onProbe && !onProbe()) return nullptr;
            if (releaseOnProbe) DropName();
            return g_variant_new_parsed("([byte 0x90, 0],)");
        }
        if (method == "GetAll") {
            const char* iface;
            g_variant_get(args, "(&s)", &iface);
            std::string_view name = iface;
            if (name == Uicc) {
                Check(path == (swapped ? Replacement : Primary), "wrong SIM path");
                return unavailable ? nullptr : g_variant_new_parsed("(@a{sv} {},)");
            }
            if (name == mm::Sim) {
                Check(path == Primary && connected && !swapped && !locked, "wrong SIM object");
                ++simReads;
                if (swapOnRead) swapped = true;
                return g_variant_new_parsed("({'Imsi': <%s>, 'OperatorIdentifier': <'00101'>, 'Active': <true>},)",
                                            std::string(15, '0').c_str());
            }
            if (name == mm::Session && (path == Internet || path == Other)) {
                auto role = path == Internet ? data.load() : other.load();
                Check(role != Data::Missing, "missing peer");
                return g_variant_new("(@a{sv})", DataProperties(role));
            }
            Check(path == (name == mm::Session ? Path : Modem), "wrong properties object");
            if (name == mm::Modem) {
                bool online = connected || Online(data) || Online(other);
                mm::Value props(g_variant_new_parsed("{'Drivers': <[%s]>, 'Plugin': <%s>,"
                        "'EquipmentIdentifier': <'test'>, 'Sim': <%o>, 'UnlockRequired': <%u>,"
                        "'State': <%i>, 'AccessTechnologies': <%u>, 'CurrentModes': <(%u, uint32 0)>}",
                        wrongDriver ? "other" : driver.load(), plugin.load(), noSim ? "/" : (swapped ? Replacement : Primary),
                        locked ? 2u : 1u, online != inconsistent ? 11 : 8, nonLte ? 2u : 16384u, allowed.load()),
                        g_variant_unref);
                GVariantDict fields;
                g_variant_dict_init(&fields, props.get());
                g_variant_dict_insert_value(&fields, "Ports", g_variant_new_parsed("[(%s, %u)]",
                                                                                port.load(), portType.load()));
                if (!noSlots) {
                    g_variant_dict_insert(&fields, "PrimarySimSlot", "u", primarySlot.load());
                    g_variant_dict_insert_value(&fields, "SimSlots",
                        g_variant_new_parsed("[%o]", wrongSlot ? Replacement : Primary));
                }
                return g_variant_new("(@a{sv})", g_variant_dict_end(&fields));
            }
            if (name == mm::Gpp)
                return g_variant_new_parsed("({'OperatorCode': <%s>, 'RegistrationState': <%u>,"
                                            "'PacketServiceState': <%u>},)",
                                            operatorCode.load(), registration.load(), packet.load());
            if (name == mm::Voice)
                return g_variant_new_parsed("({'Calls': <%*>, 'EmergencyOnly': <%b>},)",
                        active ? g_variant_new_parsed("[objectpath '/call']") : g_variant_new_parsed("@ao []"),
                        int(emergency));
            if (name == mm::Session && replace)
                return g_variant_new("(@a{sv})", DataProperties(Data::Active));
            if (name == mm::Session)
                return g_variant_new("(@a{sv})", BearerProperties(connected, "fe80::4", 3, 64, allowRoaming,
                    malformed ? nullptr : changed ? Proxies({"2001:db8::2", "2001:db8::5"}) : Proxies()));
        }
        if (method == "ListBearers") {
            if (++lists == blockAt) occupied = true;
            GVariantBuilder list;
            g_variant_builder_init(&list, G_VARIANT_TYPE("ao"));
            if (data != Data::Missing) g_variant_builder_add(&list, "o", Internet);
            if (created || occupied) g_variant_builder_add(&list, "o", Path);
            if (other != Data::Missing) g_variant_builder_add(&list, "o", Other);
            if (duplicate) g_variant_builder_add(&list, "o", Internet);
            if (removeAfterList) {
                created = connected = false;
                missing = true;
            }
            return g_variant_new("(ao)", &list);
        }
        if (method == "SetPacketServiceState") {
            Check(path == Modem && std::string_view(g_dbus_message_get_interface(msg)) == mm::Gpp &&
                  args && g_variant_is_of_type(args, G_VARIANT_TYPE("(u)")), "attach method");
            unsigned state{};
            g_variant_get(args, "(u)", &state);
            Check(state == 2 && packet == 1 && ++attach == 1 && !create && !start, "unexpected packet request");
            if (rejectAttach) return nullptr;
            packet = 2;
            if (swapOnAttach) swapped = true;
            if (releaseOnAttach) DropName();
            return g_variant_new("()");
        }
        if (method == "CreateBearer") {
            mm::Value props(g_variant_get_child_value(args, 0), g_variant_unref);
            allowRoaming = mm::Flag(props, "allow-roaming");
            Check(!created && path == Modem && mm::Text(props, "apn") == "ims" &&
                  allowRoaming == (registration == 5 || registration == 10) &&
                  mm::Number(props, "apn-type") == 4 && mm::Number(props, "ip-type") == 4, "profile");
            if (lockOnCreate) locked = true;
            if (swapOnCreate) swapped = true;
            ++create;
            if (alias) return g_variant_new("(o)", Internet);
            if (race) other = Data::Mms;
            created = true;
            return g_variant_new("(o)", Path);
        }
        if (method == "Connect") {
            auto marker = files.Path("at-bearer");
            Check(created && path == Path &&
                  (autoGen93 ? !std::filesystem::exists(marker) : ReadMarker(marker) == Path), "wrong marker");
            ++start;
            if (refuse) return nullptr;
            connected = true;
            ownerChanged = changeOwner.load();
            return g_variant_new("()");
        }
        if (start) Check(!std::filesystem::exists(files.Path("at-bearer")), "marker leaked");
        if (method == "Disconnect") {
            Check(connected && path == Path, "disconnect");
            connected = false;
            ++stop;
            return g_variant_new("()");
        }
        if (method == "DeleteBearer") {
            const char* obj;
            g_variant_get(args, "(&o)", &obj);
            Check(created && !connected && path == Modem && std::string_view(obj) == Path, "delete");
            created = leak.load();
            ++remove;
            return g_variant_new("()");
        }
        throw std::logic_error("unexpected method");
    }
};

void Own(Mock& mock, bool acquire, bool queue = false) {
    auto reply = mm::Value(g_dbus_connection_call_sync(mock.server.get(), "org.freedesktop.DBus",
            "/org/freedesktop/DBus", "org.freedesktop.DBus", acquire ? "RequestName" : "ReleaseName",
            acquire ? g_variant_new("(su)", mm::Service, queue ? 0u : 4u) : g_variant_new("(s)", mm::Service),
            G_VARIANT_TYPE("(u)"), G_DBUS_CALL_FLAGS_NO_AUTO_START, 1000, nullptr, nullptr), g_variant_unref);
    unsigned status{};
    Check(reply != nullptr, "name request");
    g_variant_get(reply.get(), "(u)", &status);
    Check(status == (queue ? 2u : 1u), "name ownership");
}

void Notify(Mock& mock, const char* iface, const char* key, const char* path = Modem) {
    auto changed = std::string_view(key) == "UnlockRequired" ?
        g_variant_new_parsed("(%s, {%s: <uint32 1>}, @as [])", iface, key) :
        g_variant_new_parsed("(%s, @a{sv} {}, [%s])", iface, key);
    Check(g_dbus_connection_emit_signal(mock.server.get(), nullptr, path, "org.freedesktop.DBus.Properties",
                                       "PropertiesChanged", changed, nullptr), "property");
}

std::atomic<bool> stopping{};
void Terminate(int) {
    stopping = true;
    mm::DiscoveryWake::Notify();
}

gboolean Tick(gpointer fn) {
    try { (*static_cast<std::function<void()>*>(fn))(); }
    catch (const std::exception& e) { g_error("fixture timer failed: %s", e.what()); }
    return G_SOURCE_CONTINUE;
}

void AttachmentTests() {
    auto running = [] { return false; };
    for (std::string_view kind : {"passive", "call", "emergency", "missing", "locked", "driver",
                                  "bearer", "modes", "unknown", "searching", "handoff"}) {
        mm::DiscoveryWake wake;
        Mock mock(true);
        Own(mock, true);
        mock.nonLte = true;
        mock.packet = kind == "unknown" ? 0u : 1u;
        mock.active = kind == "call";
        mock.emergency = kind == "emergency";
        mock.noSim = kind == "missing";
        mock.locked = kind == "locked";
        mock.wrongDriver = kind == "driver";
        mock.occupied = kind == "bearer";
        if (kind == "modes") mock.allowed = 6;
        if (kind == "searching") mock.registration = 2;
        if (kind == "handoff") mock.data = Data::StaleAddress;
        unsigned probes{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        std::function<void()> tick = [] { mm::DiscoveryWake::Notify(); };
        guint id = g_timeout_add(150, Tick, &tick);
        bool stopped{};
        try {
            if (kind == "passive") bearer.Connect(false, false, wake.Get());
            else bearer.Connect(false, false, wake.Get(), true);
        } catch (const mm::DiscoveryStopped&) { stopped = true; }
        g_source_remove(id);
        Check(stopped && mock.reads && !mock.attach && !probes && !mock.create && !mock.bad, "unsafe attachment");
        Own(mock, false);
    }
    std::puts("PASS passive discovery and ten ineligible detached candidates make no packet request");
    for (std::string_view kind : {"attached", "lte", "gsm"}) {
        mm::DiscoveryWake wake;
        Mock mock(true);
        Own(mock, true);
        // Change just one property to make the detached candidate eligible.
        if (kind == "lte") mock.packet = 0;
        if (kind == "gsm") {
            mock.nonLte = true;
            mock.packet = 1;
            mock.allowed = 6;
        }
        unsigned probes{}, step{};
        mock.onProbe = [&] {
            Check(!mock.attach && !mock.created && mock.allowed == 14, "late or ineligible probe");
            ++probes;
            return true;
        };
        Bearer bearer(running, mock.Runtime());
        std::function<void()> tick = [&] {
            Check(probes == mock.attach && !mock.create, "early IMS bearer");
            switch (++step) {
                case 1:
                    Check(!mock.attach && kind != "attached", "unnecessary attach");
                    if (kind == "lte") {
                        mock.packet = 1;
                        Notify(mock, mm::Gpp, "PacketServiceState");
                    } else {
                        mock.allowed = 14;
                        Notify(mock, mm::Modem, "CurrentModes");
                    }
                    break;
                case 2:
                    Check(kind == "gsm" && mock.attach == 1 && mock.packet == 2, "missed packet attachment");
                    for (int i = 0; i < 10; ++i) Notify(mock, mm::Gpp, "PacketServiceState");
                    break;
                case 3:
                    mock.nonLte = false;
                    Notify(mock, mm::Modem, "AccessTechnologies");
                    break;
                default: throw std::logic_error("packet discovery stalled");
            }
        };
        guint id = g_timeout_add(300, Tick, &tick);
        bearer.Connect(false, false, wake.Get(), true);
        g_source_remove(id);
        Check(step == (kind == "gsm" ? 3u : kind == "lte" ? 1u : 0u) &&
              mock.attach == unsigned(kind != "attached") && probes == 1 && mock.create == 1 &&
              mock.start == 1 && bearer.Healthy() && bearer.Close() && mock.remove == 1 &&
              mock.packet == 2 && !mock.bad, "attach then activate");
        Own(mock, false);
    }
    std::puts("PASS attached LTE, detached LTE and GSM, packet and mode wakeups, single attach before IMS");
    for (std::string_view kind : {"unsupported", "reject", "owner", "sim"}) {
        mm::DiscoveryWake wake;
        Mock mock(true), next(true);
        Own(mock, true);
        if (kind == "owner") Own(next, true, true);
        mock.packet = 1;
        mock.rejectAttach = kind == "reject";
        mock.swapOnAttach = kind == "sim";
        mock.releaseOnAttach = kind == "owner";
        unsigned probes{}, step{};
        mock.onProbe = [&] { ++probes; return kind != "unsupported"; };
        Bearer bearer(running, mock.Runtime());
        std::function<void()> tick = [&] {
            if (++step == 1) {
                for (int i = 0; i < 10; ++i) Notify(mock, mm::Gpp, "PacketServiceState");
            } else mm::DiscoveryWake::Notify();
        };
        guint id = g_timeout_add(250, Tick, &tick);
        bool stopped{}, refused{};
        try { bearer.Connect(false, false, wake.Get(), true); }
        catch (const mm::DiscoveryStopped&) { stopped = true; }
        catch (const std::runtime_error&) { refused = true; }
        g_source_remove(id);
        Check(mock.attach == unsigned(kind != "unsupported") && probes == 1 &&
              !mock.create && !next.create && !next.attach &&
              !mock.bad && !next.bad && (stopped || (kind != "reject" && refused)), "stale packet request");
        Own(kind == "owner" ? next : mock, false);
    }
    std::puts("PASS unsupported USIM prevents attachment, rejection stays idle, changed owner or SIM prevents activation");
}

void PeerDiscovery() {
    for (std::string_view kind : {"idle", "active", "late", "detached", "idle-mms", "active-mms", "detached-mms"}) {
        mm::DiscoveryWake wake;
        Mock mock(true);
        Own(mock, true);
        bool idle = kind.starts_with("idle");
        bool detached = kind.starts_with("detached");
        auto role = kind.ends_with("-mms") ? (idle ? Data::IdleMms : Data::Mms) :
                                             (idle ? Data::Idle : Data::Active);
        mock.data = kind == "late" ? Data::Suspended : role;
        if (idle || detached) mock.packet = 1;
        unsigned probes{}, step{};
        mock.onProbe = [&] {
            Check(mock.data != Data::Suspended && !detached, "probed with unsafe peer");
            ++probes;
            return true;
        };
        Bearer bearer([] { return false; }, mock.Runtime());
        std::function<void()> tick = [&] {
            Check(!mock.create && !mock.attach && !probes && ++step == 1, "unexpected peer wait");
            if (detached) mm::DiscoveryWake::Notify();
            else {
                Check(kind == "late", "valid peer rejected");
                mock.data = Data::Active;
                Notify(mock, mm::Session, "Suspended", Internet);
            }
        };
        guint id = g_timeout_add(400, Tick, &tick);
        bool stopped{};
        try { bearer.Connect(false, false, wake.Get(), true); }
        catch (const mm::DiscoveryStopped&) { stopped = true; }
        g_source_remove(id);
        if (detached) {
            Check(stopped && !mock.attach && !probes && !mock.create, "active peer triggered attachment");
        } else {
            Check(!stopped && probes == 1 && mock.attach == unsigned(idle) &&
                  mock.create == 1 && mock.start == 1 && bearer.Healthy() && bearer.Close() &&
                  mock.stop == 1 && mock.remove == 1 && mock.packet == 2, "peer discovery");
            bearer.VerifyIdle();
        }
        Check(!mock.bad && mock.data == role, "peer mutation");
        Own(mock, false);
    }
    std::puts("PASS discovery with Internet or MMS, bearer-only wakeup and packet attachment only with idle data");
}

void ModemRemovalTests() {
    // Radio power-off can remove the modem before imsd releases its
    // bearer while the same ModemManager process still owns the name.
    for (std::string_view kind : {"removed", "after-list", "stale", "orphan", "unknown", "unreadable",
                                  "no-introspection", "stop"}) {
        Mock mock(true);
        Own(mock, true);
        mm::DiscoveryWake wake;
        Bearer bearer([] { return false; }, mock.Runtime());
        bearer.Connect(false, false, wake.Get(), true);
        Check(bearer.Healthy(), "established session before radio loss");
        mock.nonLte = true;
        Check(!bearer.Healthy() && bearer.Interrupted(mm::Loss::Monitor), "lost radio");
        if (kind == "after-list") {
            mock.removeAfterList = true;
        } else {
            mock.missing = kind != "unreadable" && kind != "stale";
            mock.failAccess = kind == "unreadable" || kind == "no-introspection";
            mock.created = kind == "orphan";
            mock.connected = false;
            mock.failInventory = kind == "unknown";
            mock.failIntrospection = kind == "no-introspection";
            mock.stale = kind == "stale";
        }
        auto result = bearer.Release(kind != "stop");
        if (kind == "removed" || kind == "after-list")
            Check(result == mm::Release::Vanished, "removed modem prevented rediscovery");
        else
            Check(result == mm::Release::Incomplete, "unverified modem removal accepted");
        Check(!mock.stop && !mock.remove && !mock.bad && bearer.Close(), "unexpected teardown");
    }
    std::puts("PASS modem removal before or during release, stale bearer export, orphan and failed reads");
}

void RecoveryTests() {
    Check(mm::MayRecover(true, true, false, false) && mm::Rediscover == 75, "established session");
    Check(!mm::MayRecover(false, true, false, false) && !mm::MayRecover(true, false, false, false) &&
          !mm::MayRecover(true, true, true, false) && !mm::MayRecover(true, true, false, true),
          "one shot, failed registration, hold or explicit stop");
    auto running = [] { return false; };
    for (std::string_view kind : {"link", "gone", "swap", "owner", "bus", "leftover", "foreign", "leak"}) {
        Mock old(true), next(true);
        Own(old, true);
        old.data = next.data = Data::Active;
        mm::DiscoveryWake wake;
        Bearer bearer(running, old.Runtime());
        bearer.Connect(false, false, wake.Get(), true);
        Check(bearer.Healthy() && !bearer.Interrupted(mm::Loss::None) &&
              !bearer.Interrupted(mm::Loss::Bus) && !bearer.Interrupted(mm::Loss::Provider),
              "healthy owner or provider name collision");
        auto expected = mm::Release::Clean;
        bool cleanup = true;
        if (kind == "link") {
            old.nonLte = true;
            Check(!bearer.Healthy() && bearer.Interrupted(mm::Loss::Monitor), "radio loss");
        } else if (kind == "gone") {
            old.created = old.connected = false;
            Check(!bearer.Healthy(), "disappeared bearer");
            expected = mm::Release::Vanished;
            cleanup = false;
        } else if (kind == "swap" || kind == "owner") {
            Own(next, true, true);
            if (kind == "owner") {
                Check(g_dbus_connection_close_sync(old.server.get(), nullptr, nullptr), "retire owner");
                expected = mm::Release::Vanished;
                cleanup = false;
            } else Own(old, false);
            Check(!bearer.Healthy() && bearer.Interrupted(mm::Loss::Provider), "owner replacement");
        } else if (kind == "bus") {
            Check(g_dbus_connection_close_sync(old.client.get(), nullptr, nullptr), "close bus");
            Check(!bearer.Healthy() && bearer.Interrupted(mm::Loss::Bus), "closed bus");
            expected = mm::Release::Vanished;
            cleanup = false;
        } else {
            old.replace = kind == "foreign";
            old.leak = kind == "leak";
            old.stale = kind == "leftover";
            expected = mm::Release::Incomplete;
            cleanup = kind != "foreign";
        }
        Check(bearer.Release(true) == expected && bearer.Close() && old.stop == unsigned(cleanup) &&
              old.remove == unsigned(cleanup) && !old.bad && !next.bad && !next.stop && !next.remove &&
              !next.create && old.data == Data::Active && next.data == Data::Active, "isolated recovery");
    }
    std::puts("PASS MT6293 recovery eligibility, radio loss, owner and bus loss, stale bearer export and unsafe rollback");
}

void BackendTests() {
    for (bool qmi : {false, true}) {
        mm::DiscoveryWake wake;
        Mock mock(true);
        mock.missing = true;
        mock.noSim = true;
        mock.plugin = qmi ? "qcom-soc" : "mtk-soc";
        mock.driver = "unverified";
        mock.port = "cdc-wdm0";
        unsigned step{};
        std::function<void()> tick = [&] {
            switch (++step) {
                case 1: Own(mock, true); return;
                case 2: mock.missing = false; mock.ambiguous = true; break;
                case 3: mock.ambiguous = false; break;
                case 4: mock.port = "qrtr0"; mock.portType = 3; break;
                case 5: mock.portType = 6; mock.driver = "mt6763-md1"; break;
                default: throw std::logic_error("backend discovery stalled");
            }
            Notify(mock, mm::Modem, qmi ? "Ports" : "Drivers");
        };
        auto timer = g_timeout_add(250, Tick, &tick);
        auto selected = mm::DetectBackend(wake.Get(), mock.client.get());
        g_source_remove(timer);
        Own(mock, false);
        Check(step == 5 && selected.modem == Modem &&
              selected.backend == (qmi ? mm::Backend::Qmi : mm::Backend::MediaTek),
              "wrong or premature backend");
        Check(!mock.create && !mock.attach && !mock.simReads && !mock.bad,
              "backend discovery changed modem state");
    }
    std::puts("PASS late manager, missing and ambiguous modems, MediaTek driver and Qualcomm QRTR detection");
}

void DiscoveryTests() {
    BackendTests();
    RecoveryTests();
    ModemRemovalTests();
    AttachmentTests();
    PeerDiscovery();
    mm::DiscoveryWake wake;
    auto running = [] { return stopping.load(); };
    {
        Mock old(true), next(true);
        next.noSim = true;
        next.locked = true;
        next.nonLte = true;
        next.active = true;
        next.occupied = true;
        next.emergency = true;
        next.wrongDriver = true;
        next.operatorCode = "";
        next.registration = 0;
        old.missing = true;
        unsigned step{}, probes{}, before{};
        next.onProbe = [&] {
            ++probes;
            return true;
        };
        Bearer bearer(running, next.Runtime());
        std::function<void()> tick = [&] {
            Check(!next.create && !old.create && !probes, "activation before readiness");
            if (step >= 5) {
                Check(next.reads > before, "missed property wakeup");
                before = next.reads;
            }
            switch (++step) {
                case 1: Own(old, true); break;
                case 2:
                    Check(old.reads, "missed late manager");
                    old.missing = false;
                    old.noSim = true;
                    Check(g_dbus_connection_emit_signal(old.server.get(), nullptr, mm::Root,
                        "org.freedesktop.DBus.ObjectManager", "InterfacesAdded",
                        g_variant_new_parsed("(%o, {%s: @a{sv} {}})", Modem, mm::Modem), nullptr), "added");
                    break;
                case 3:
                    Check(old.reads >= 2, "missed late modem");
                    Own(old, false);
                    Own(next, true);
                    break;
                case 4:
                    Check(next.reads, "missed owner change");
                    before = next.reads;
                    for (int i = 0; i < 10; ++i) Notify(next, mm::Modem, "SignalQuality");
                    break;
                case 5:
                    Check(before == next.reads, "idle polling or quality wakeup");
                    next.operatorCode = "00101";
                    Notify(next, mm::Gpp, "OperatorCode");
                    break;
                case 6: next.registration = 5; Notify(next, mm::Gpp, "RegistrationState"); break;
                case 7: next.wrongDriver = false; Notify(next, mm::Modem, "Drivers"); break;
                case 8: next.nonLte = false; Notify(next, mm::Modem, "AccessTechnologies"); break;
                case 9: next.active = false; Notify(next, mm::Voice, "Calls"); break;
                case 10: next.emergency = false; Notify(next, mm::Voice, "EmergencyOnly"); break;
                case 11: next.occupied = false; Notify(next, mm::Modem, "Bearers"); break;
                case 12: next.noSim = false; Notify(next, mm::Modem, "Sim"); break;
                case 13: next.locked = false; Notify(next, mm::Modem, "UnlockRequired"); break;
                default: throw std::logic_error("late discovery stalled");
            }
        };
        guint id = g_timeout_add(240, Tick, &tick);
        bearer.Connect(false, false, wake.Get());
        g_source_remove(id);
        Check(step == 13 && probes == 1 && next.create == 1 && next.start == 1 &&
              bearer.ManagerOwner() == g_dbus_connection_get_unique_name(next.server.get()) &&
              bearer.Healthy() && bearer.Close() && next.remove == 1 && !next.bad && !old.bad, "late startup");
        Own(next, false);
        std::puts("PASS late manager, modem, owner replacement, operator, LTE, call, bearer, SIM and unlock");
    }
    {
        Mock mock(true);
        Own(mock, true);
        mock.noSim = true;
        unsigned probes{}, step{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        std::function<void()> tick = [&] {
            Check(!mock.create && !probes && ++step == 1 && mock.reads == 1, "SIM idle");
            mock.noSim = false;
            Notify(mock, mm::Modem, "Sim");
        };
        guint id = g_timeout_add(360, Tick, &tick);
        bearer.Connect(false, false, wake.Get());
        g_source_remove(id);
        Check(step == 1 && probes == 1 && mock.create == 1 && bearer.Close() && !mock.bad, "SIM wake");
        Own(mock, false);
        std::puts("PASS no-SIM idle without polling, Sim alone enables discovery");
    }
    {
        Mock mock(true);
        Own(mock, true);
        mock.blockAt = 2;
        unsigned probes{}, step{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        std::function<void()> tick = [&] {
            Check(!mock.create && !probes && ++step == 1 && mock.occupied, "pre-probe race");
            mock.occupied = false;
            Notify(mock, mm::Modem, "Bearers");
        };
        guint id = g_timeout_add(240, Tick, &tick);
        bearer.Connect(false, false, wake.Get());
        g_source_remove(id);
        Check(step == 1 && probes == 1 && mock.create == 1 && bearer.Close() && !mock.bad, "pre-probe retry");
        Own(mock, false);
        std::puts("PASS final pre-probe check loses readiness, waits for a new event and activates once");
    }
    {
        Mock mock(true);
        Own(mock, true);
        mock.unavailable = true;
        mock.refuse = true;
        unsigned probes{}, step{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        std::function<void()> tick = [&] {
            Check(!mock.create && !probes && ++step == 1 && mock.reads == 1, "late UICC interface");
            mock.unavailable = false;
            Check(g_dbus_connection_emit_signal(mock.server.get(), nullptr, mm::Root,
                "org.freedesktop.DBus.ObjectManager", "InterfacesAdded",
                g_variant_new_parsed("(%o, {%s: @a{sv} {}})", Primary, Uicc), nullptr), "UICC added");
        };
        guint id = g_timeout_add(240, Tick, &tick);
        Refused([&] { bearer.Connect(false, false, wake.Get()); });
        g_source_remove(id);
        Check(step == 1 && probes == 1 && mock.create == 1 && mock.start == 1 &&
              mock.remove == 1 && !mock.bad, "repeated rejected activation");
        Own(mock, false);
        std::puts("PASS late UICC interface, one rejected activation and cleanup");
    }
    {
        Mock mock(true);
        Own(mock, true);
        unsigned probes{};
        mock.onProbe = [&] { ++probes; return false; };
        Bearer denied(running, mock.Runtime());
        Refused([&] { denied.Connect(false, false, wake.Get()); });
        Check(probes == 1 && !mock.create && !mock.bad, "card rejection repeated");
        probes = 0;
        mock.onProbe = [&] { ++probes; mock.locked = true; return true; };
        Bearer locked(running, mock.Runtime());
        Refused([&] { locked.Connect(false, false, wake.Get()); });
        Check(probes == 1 && !mock.create && !mock.bad, "SIM locked across probe");
        mock.locked = false;
        probes = 0;
        mock.onProbe = [&] { ++probes; mock.releaseOnProbe = true; return true; };
        Bearer bearer(running, mock.Runtime());
        Refused([&] { bearer.Connect(false, false, wake.Get()); });
        Check(probes == 1 && !mock.create && !mock.bad, "owner changed across probe");
        std::puts("PASS probe rejection, SIM lock or owner loss prevents creation without another probe");
    }
    for (bool lock : {false, true}) {
        Mock mock(true);
        Own(mock, true);
        mock.lockOnCreate = lock;
        mock.swapOnCreate = !lock;
        unsigned probes{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        Refused([&] { bearer.Connect(false, false, wake.Get()); });
        Check(probes == 1 && mock.create == 1 && mock.remove == 1 && !mock.start && !mock.stop &&
              !mock.created && !mock.connected && !mock.simReads && !mock.bad &&
              !std::filesystem::exists(mock.files.Path("at-bearer")), "changed SIM at CreateBearer");
        Own(mock, false);
        std::puts(lock ? "PASS lock in CreateBearer, one deletion and no Connect" :
                         "PASS SIM replacement in CreateBearer, one deletion and no Connect");
    }
    {
        Mock mock(true);
        Own(mock, true);
        unsigned probes{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        bearer.Connect(false, false, wake.Get());
        auto info = bearer.Subscriber();
        Check(info.operatorId == "00101" && info.imsi.size() == 15 && info.equipment == "test" &&
              probes == 1 && mock.simReads == 1 && bearer.CardCurrent() && bearer.Healthy(), "identity");
        std::array<std::uint8_t, 16> bytes{};
        Check(!bearer.Authenticate(bytes, bytes) && mock.challenges == 1, "pinned authentication");
        mock.locked = true;
        Check(!bearer.Authenticate(bytes, bytes) && mock.challenges == 1, "challenge sent to locked SIM");
        Check(!bearer.CardCurrent() && !bearer.Healthy(), "late SIM lock");
        Refused([&] { bearer.Subscriber(); });
        Check(mock.simReads == 1, "read locked SIM");
        mock.locked = false;
        mock.swapOnRead = true;
        Refused([&] { bearer.Subscriber(); });
        Check(mock.simReads == 2 && !bearer.CardCurrent() && !bearer.Healthy(), "late SIM change");
        Refused([&] { bearer.Subscriber(); });
        Check(mock.simReads == 2 && probes == 1 && bearer.Close() && mock.stop == 1 &&
              mock.remove == 1 && !mock.bad, "changed SIM cleanup");
        mock.swapped = false;
        Check(!bearer.Authenticate(bytes, bytes) && mock.challenges == 1 && !mock.bad, "closed session");
        Own(mock, false);
        std::puts("PASS pinned identity, late SIM lock and replacement during identity read");
    }
    {
        Mock mock(true);
        mock.onProbe = [] { return false; };
        Bearer bearer(running, mock.Runtime());
        std::jthread closer([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            g_dbus_connection_close_sync(mock.client.get(), nullptr, nullptr);
        });
        Refused([&] { bearer.Connect(false, false, wake.Get()); });
        Check(!mock.create && !mock.bad, "bus loss");
        std::puts("PASS private bus loss ends the idle wait");
    }
    {
        Mock mock(true);
        auto previous = signal(SIGTERM, Terminate);
        mock.onProbe = [] { return false; };
        Bearer bearer(running, mock.Runtime());
        std::jthread signaler([] {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            raise(SIGTERM);
        });
        bool stopped{};
        try { bearer.Connect(false, false, wake.Get()); }
        catch (const mm::DiscoveryStopped&) { stopped = true; }
        signal(SIGTERM, previous);
        Check(stopping && stopped && !mock.create && !mock.bad, "missed termination");
        std::puts("PASS SIGTERM wakes idle discovery without a modem or periodic timer");
    }
}

void Transport() {
    Temp files;
    auto sent = [&](const char* command) { return std::filesystem::file_size(files.Path(command)) != 0; };
    for (auto command : {"ims_get_version", "ims_usim_ready", "ims_activate"})
        files.Put(command, "");
    auto first = Set(Set(Ready, "sent=1", "sent=0"), "consumed=1", "consumed=0");
    files.Put("ims", Set(first, "version=1 protocol=compatible", "version=0 protocol=idle"));
    int cards = 0;
    gen93::Prepare(gen93::Transport(files.dir), [&] {
        if (sent("ims_get_version")) files.Put("ims", sent("ims_usim_ready") ? Ready : first);
        return false;
    }, [&] {
        Check(sent("ims_get_version") && !sent("ims_usim_ready"), "USIM notification before probe");
        ++cards;
    });
    Check(cards == 1 && sent("ims_usim_ready"), "transport preparation");
    for (auto command : {"ims_get_version", "ims_usim_ready"}) files.Put(command, "");
    auto running = [] { return false; };
    gen93::Prepare(gen93::Transport(files.dir), running, [&] { ++cards; });
    Check(cards == 2 && !sent("ims_get_version") && !sent("ims_usim_ready"), "duplicate transport commands");
    for (auto [key, val] : std::vector<std::pair<std::string, std::string>>{
             {"consumed=1", "consumed=0"}, {"usim=1", "usim=0"}, {"isim=0", "isim=1"},
             {"partial=0", "partial=1"}, {"pdn=0", "pdn=1"}, {"online=1", "online=0"},
             {"timed_out=0", "timed_out=1"}, {"malformed=0", "malformed=1"},
             {"version=1", "version=0"}, {"protocol=compatible", "protocol=incompatible"},
             {"queued=0", "queued=1"}, {"invalid=0", "invalid=0 invalid=0"}}) {
        files.Put("ims", Set(Ready, key, val));
        Refused([&] { gen93::Prepare(gen93::Transport(files.dir), running, [] {}); });
    }
    for (auto key : {"confirmations", "aborts", "indications", "pdn_response", "pdn_info", "pdn_change", "apn_lock"}) {
        files.Put("ims", Set(Ready, std::string(key) + "=0", std::string(key) + "=1"));
        Refused([&] { gen93::Activate(gen93::Transport(files.dir), -1, running); });
        Check(!sent("ims_activate"), "stale activation");
    }
    auto reply = Set(Set(Ready, "activation=idle", "activation=reply"), "confirmations=0", "confirmations=1");
    int peers[2];
    Check(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, peers) == 0, "fake activation request");
    imsd::mtk_soc::link::Fd server(peers[0]), client(peers[1]);
    for (auto [code, expected] : std::map<std::string, char>{
             {"context", 'C'}, {"deferred", 'D'}, {"reject", 'R'}, {"reject29", 'R'}, {"reject33", 'R'},
             {"unknown", 0}, {"empty", 0}}) {
        files.Put("ims_activate", "");
        files.Put("ims", Ready);
        auto activate = [&] {
            return gen93::Activate(gen93::Transport(files.dir), server.fd, [&] {
                if (sent("ims_activate")) files.Put("ims", Set(reply, "none", code));
                return false;
            });
        };
        if (expected) Check(activate() == expected, "activation result");
        else Refused(activate);
    }
    auto path = files.Path("activate");
    for (std::string_view kind : {"auto", "pid", "owner", "path", "truncated"}) {
        files.Put("ims", Ready);
        files.Put("ims_activate", "");
        auto connect = [&] {
            gen93::Connect(gen93::Transport(files.dir), path, Path, getpid() + int(kind == "pid"), running,
                           [&] { return kind != "owner"; }, [&] {
                if (kind == "auto") return;
                imsd::mtk_soc::link::Fd fd(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
                sockaddr_un addr{};
                addr.sun_family = AF_UNIX;
                std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
                Check(::connect(fd.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "peer");
                auto request = std::string(Path);
                if (kind == "path") request += '0';
                if (kind == "truncated") request += std::string(129, '0');
                send(fd.fd, request.c_str(), request.size(), MSG_NOSIGNAL);
                pollfd conn{fd.fd, POLLIN, 0};
                Check(poll(&conn, 1, 2000) == 1, "activation callback timeout");
                char result;
                auto bytes = recv(fd.fd, &result, 1, 0);
                if (kind == "owner") Check(bytes == 1 && result == 'F', "stale owner was authorized");
                else Check(bytes <= 0, "invalid peer got reply");
            });
        };
        if (kind == "auto") connect();
        else Refused(connect);
        Check(!sent("ims_activate") && !std::filesystem::exists(path), "activation rollback");
    }
}

void Subscriptions() {
    const std::string first =
        "state=3 insert=0 wire0_state=2 wire0_insert=0 wire0_usim=1 wire0_isim=0 "
        "wire1_state=1 wire1_insert=0 wire1_usim=0 wire1_isim=0";
    const std::string second =
        "state=3 insert=0 wire0_state=1 wire0_insert=0 wire0_usim=0 wire0_isim=0 "
        "wire1_state=2 wire1_insert=0 wire1_usim=1 wire1_isim=0";
    Temp files;
    auto running = [] { return false; };
    for (auto suffix : {second, Set(first, "wire1_insert=0", ""), first + " wire1_state=1",
                        Set(first, "state=3", "state=2"), Set(first, "wire1_usim=0", "wire1_usim=1"),
                        Set(first, "wire1_state=1", "wire1_state=1x")}) {
        files.Put("ims", Ready + suffix);
        Refused([&] { gen93::Transport check(files.dir); });
    }
    auto pending = Set(Set(Ready, "sent=1", "sent=0"), "consumed=1", "consumed=0");
    files.Put("ims_usim_ready", "");
    files.Put("ims_activate", "");
    files.Put("ims", pending + first);
    gen93::Transport transport(files.dir);
    for (auto suffix : {second, std::string{}}) {
        files.Put("ims", pending + first);
        Refused([&] {
            gen93::Prepare(transport, running, [&] { files.Put("ims", pending + suffix); });
        });
        Check(!std::filesystem::file_size(files.Path("ims_usim_ready")), "stale USIM notification");
        files.Put("ims", Ready + suffix);
        Refused([&] { gen93::Activate(transport, -1, running); });
        Check(!std::filesystem::file_size(files.Path("ims_activate")), "wrong activation target");
    }
    for (auto suffix : {first, std::string{}}) {
        files.Put("ims", Ready + suffix);
        for (bool disconnect : {false, true}) {
            int peers[2];
            Check(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, peers) == 0, "activation peer");
            imsd::mtk_soc::link::Fd server(peers[0]), client(peers[1]);
            int checks{};
            Refused([&] {
                gen93::Activate(gen93::Transport(files.dir), server.fd, [&] {
                    if (++checks == 1) return false;
                    if (disconnect) Check(shutdown(client.fd, SHUT_RDWR) == 0, "peer shutdown");
                    return !disconnect;
                });
            });
            Check(checks == 2 && !std::filesystem::file_size(files.Path("ims_activate")),
                  "cancelled activation reached the modem");
        }
        for (std::string_view kind : {"first", "unknown", "second", "mismatch", "locked",
                                      "replaced", "reselected", "probe"}) {
            Mock mock;
            mock.files.Put("ims", (kind == "reselected" ? pending : Ready) + suffix);
            mock.files.Put("ims_usim_ready", "");
            mock.primarySlot = kind == "second" ? 2 : 1;
            mock.noSlots = kind == "unknown";
            mock.wrongSlot = kind == "mismatch";
            mock.locked = kind == "locked";
            unsigned probes = 0;
            mock.onProbe = [&] {
                ++probes;
                mock.swapped = kind == "replaced";
                if (kind == "reselected") mock.primarySlot = 2;
                return kind != "probe";
            };
            Bearer bearer(running, mock.Runtime());
            auto prepare = [&] { bearer.Connect(false, true); };
            bool ok = kind == "first" || kind == "unknown";
            if (ok) prepare();
            else Refused(prepare);
            Check(probes == unsigned(ok || kind == "replaced" || kind == "reselected" || kind == "probe") &&
                  !mock.bad && !mock.create && !std::filesystem::file_size(mock.files.Path("ims_usim_ready")),
                  "transport card proof");
        }
        Mock mock;
        mock.files.Put("ims", Ready + suffix);
        mock.autoGen93 = true;
        Bearer bearer(running, mock.Runtime());
        bearer.Connect(true, false);
        Check(bearer.Healthy(), "missing Gen93 bearer");
        mock.primarySlot = 2;
        Check(!bearer.Healthy() && bearer.Close() && mock.remove == 1 && mock.stop == 1 && !mock.bad,
              "primary slot changed while active");
    }
    std::puts("PASS Gen93 indexed and legacy card proof, changed selection and pre-publication cancellation");
    // The AT bearer delegates subscription selection to the modem plugin.
    Mock at;
    at.primarySlot = 2;
    at.wrongSlot = true;
    Bearer bearer(running, at.Runtime());
    bearer.Connect(false, false);
    Check(bearer.Healthy() && bearer.Close() && !at.bad && at.remove == 1 && at.stop == 1,
          "Gen93 guard affected AT activation");
    std::puts("PASS AT activation with the second SIM selected and no Gen93 status file");
}

void RetentionTests() {
    namespace fs = std::filesystem;
    Temp sys;
    fs::path root(sys.dir);
    auto net = root / "class/net" / Device;
    auto driver = root / "bus/platform/drivers/mt6763-md1";
    fs::create_directories(net);
    fs::create_directories(driver);
    fs::create_directories(root / "wwan");
    fs::create_directories(root / "selected");
    fs::create_directories(root / "other");
    fs::create_directory_symlink(root / "wwan", net / "device");
    fs::create_directory_symlink(root / "selected", root / "wwan/device");
    fs::create_directory_symlink(driver, root / "selected/driver");
    fs::create_directory_symlink(driver, root / "other/driver");
    fs::create_directory_symlink(root / "other", driver / "other");
    sys.Put("other/suspend_retention", "1\n");
    Check(!SuspendRetention(root), "ignore another modem and default to no retention");
    for (auto value : {"0\n", "", "y\n", "10", "1\n1"}) {
        sys.Put("selected/suspend_retention", value);
        Check(!SuspendRetention(root), "power-off or unknown mode disarms alarm");
    }
    sys.Put("selected/suspend_retention", "1\n");
    Check(SuspendRetention(root), "selected IMS modem retains its bearer");
    fs::remove(root / "selected/driver");
    fs::create_directory_symlink(root / "other", root / "selected/driver");
    Check(!SuspendRetention(root), "unexpected driver");
}

void Platforms() {
    static_assert(Backend("mtk-soc") && Backend("mt6293") && !Backend("mtk") && !Backend("qmi"));
    Check(!Session([] { return false; }).RetainsBearerOnSuspend(), "no alarm before bearer selection");
    for (auto plugin : {"mtk-soc", "mtk"}) {
        Mock mock;
        mock.plugin = plugin;
        Bearer pdn([] { return false; }, mock.Runtime());
        pdn.Connect(false, false);
        Check(pdn.Healthy(), "verified driver");
        mock.driver = "mtk_t7xx";
        Check(!pdn.Healthy(), "driver changed");
        mock.driver = "mt6763-md1";
        mock.plugin = "mtk-legacy";
        Check(!pdn.Healthy(), "plugin changed");
        Check(pdn.Close() && !mock.bad && !mock.created, "platform change cleanup");
    }
    for (auto plugin : {"mtk-soc", "mtk", "mtk-legacy", "generic"}) {
        Mock mock;
        mock.plugin = plugin;
        if (std::string_view(plugin) == "mtk-soc" || std::string_view(plugin) == "mtk")
            mock.driver = "mtk_t7xx";
        int probes = 0;
        mock.onProbe = [&] { ++probes; return true; };
        Bearer pdn([] { return false; }, mock.Runtime());
        Refused([&] { pdn.Connect(false, false); });
        Check(!mock.bad && !mock.create && !probes, "unverified modem reached the USIM");
    }
    std::puts("PASS MediaTek SoC plugin and legacy alias restricted to the verified driver");
}

void Registration() {
    for (const char* code : {"", "0010", "00101x", "0010 ", "0010123"}) {
        Mock mock;
        mock.operatorCode = code;
        Bearer pdn([] { return false; }, mock.Runtime());
        Refused([&] { pdn.Connect(false, false); });
        Check(!mock.bad && !mock.create, "malformed network code");
    }
    for (unsigned state : {1u, 5u, 9u, 10u}) {
        Mock mock;
        mock.registration = state;
        mock.operatorCode = "999001";
        Bearer pdn([] { return false; }, mock.Runtime());
        pdn.Connect(false, false);
        Check(pdn.Healthy(), "three-digit MNC on registered LTE");
        mock.operatorCode = "99901";
        Check(!pdn.Healthy(), "serving network changed");
        Check(pdn.Close() && !mock.bad && !mock.created, "network change cleanup");
    }
}

void Lifecycle() {
    for (std::string_view kind : {"success", "operator", "owner", "searching", "sms-only", "foreign", "call", "emergency",
                                  "rat", "conflict", "transport", "probe", "handoff", "reject", "stop"}) {
        Mock mock;
        mock.changeOwner = kind == "owner";
        if (kind == "searching") mock.registration = 2;
        if (kind == "sms-only") mock.registration = 7;
        mock.nonLte = kind == "rat";
        mock.foreign = kind == "foreign";
        mock.active = kind == "call";
        mock.emergency = kind == "emergency";
        mock.refuse = kind == "reject";
        mock.malformed = kind == "handoff";
        if (kind == "transport") mock.files.Put("ims", Ready);
        if (kind == "conflict") mock.files.Put("at-bearer", "other");
        int probes = 0;
        bool stopping = false;
        {
            mock.onProbe = [&] {
                ++probes;
                if (kind == "operator") mock.operatorCode = "00102";
                stopping = kind == "stop";
                return kind != "probe";
            };
            Bearer pdn([&] { return stopping; }, mock.Runtime());
            if (kind == "success") {
                pdn.Connect(false, false);
                Check(pdn.Healthy() && pdn.servers.size() == 2 && pdn.local == "fe80::4", "healthy session");
                Check(pdn.ModemPath() == Modem && pdn.ManagerOwner() == ":1.7", "provider modem binding");
                mock.active = true;
                Check(pdn.Healthy(), "a call after activation keeps the bearer");
                mock.active = false;
                Check(!std::filesystem::exists(mock.files.Path("at-bearer")), "lingering marker");
                mock.registration = 5;
                Check(!pdn.Healthy(), "roaming policy changed");
                mock.registration = 1;
                mock.ownerChanged = true;
                Check(!pdn.Healthy(), "owner");
                mock.ownerChanged = false;
                mock.changed = true;
                Check(!pdn.Healthy(), "changed handoff");
                mock.changed = false;
                Check(pdn.Healthy(), "restored handoff");
                mock.malformed = true;
                Check(!pdn.Healthy(), "missing P-CSCF list");
                mock.malformed = false;
                Check(pdn.Close() && pdn.Close() && !pdn.Healthy(), "close");
                pdn.VerifyIdle();
                mock.occupied = true;
                Refused([&] { pdn.VerifyIdle(); });
            } else if (kind == "transport") {
                pdn.Connect(false, true);
            } else Refused([&] { pdn.Connect(false, false); });
        }
        const bool activated = kind == "success" || kind == "owner" || kind == "handoff";
        const bool attempted = activated || kind == "reject";
        const bool shouldCreate = attempted || kind == "conflict";
        Check(!mock.bad && !mock.created && !mock.connected && mock.create == unsigned(shouldCreate) &&
              mock.start == unsigned(attempted) && mock.remove == unsigned(shouldCreate) &&
              mock.stop == unsigned(activated), "bearer rollback");
        Check(probes == int(shouldCreate || kind == "transport" || kind == "operator" || kind == "probe" || kind == "stop"), "card checks");
        if (kind == "conflict") Check(ReadMarker(mock.files.Path("at-bearer")) == "other", "foreign marker removed");
        else Check(!std::filesystem::exists(mock.files.Path("at-bearer")), "marker left on failure");
    }
}

void MmsProfiles() {
    auto peer = [](const char* key, GVariant* field) {
        mm::Value base(g_variant_ref_sink(DataProperties(Data::Mms)), g_variant_unref);
        auto profile = mm::Field(base, "Properties", "a{sv}");
        GVariantDict props, bearer;
        g_variant_dict_init(&props, profile.get());
        if (field) g_variant_dict_insert_value(&props, key, field);
        else g_variant_dict_remove(&props, key);
        g_variant_dict_init(&bearer, base.get());
        g_variant_dict_insert_value(&bearer, "Properties", g_variant_dict_end(&props));
        return DataConnected(mm::Value(g_variant_dict_end(&bearer), g_variant_unref));
    };
    Check(peer("allowed-auth", g_variant_new_uint32(1)) && peer("force", g_variant_new_boolean(false)) &&
          peer("allow-roaming", g_variant_new_boolean(true)), "valid dedicated MMS profile");
    Refused([&] { peer("ip-type", nullptr); });
    Refused([&] { peer("ip-type", g_variant_new_uint32(G_MAXUINT32)); });
    Refused([&] { peer("allowed-auth", g_variant_new_uint32(3)); });
    Refused([&] { peer("profile-id", g_variant_new_int32(1)); });
    Refused([&] { peer("apn", g_variant_new_string("ims")); });
    Refused([&] { peer("apn-type", g_variant_new_uint32(8 | 4)); });
    Refused([&] { peer("force", g_variant_new_boolean(true)); });
    Refused([&] { peer("force", g_variant_new_uint32(0)); });
    for (auto key : {"user", "password", "profile-name", "number"})
        Refused([&] { peer(key, g_variant_new_string("test")); });
    for (auto key : {"multiplex", "rm-protocol", "access-type-preference", "roaming-allowance"})
        Refused([&] { peer(key, g_variant_new_uint32(1)); });
    std::puts("PASS dedicated MMS requires explicit IPv4, no authentication, no force and no profile override");
}

void Coexistence() {
    auto running = [] { return false; };
    for (auto role : {Data::Missing, Data::Idle, Data::Active, Data::Untyped, Data::Shared, Data::Mms, Data::IdleMms}) {
        Mock mock;
        mock.data = role;
        mock.other = Data::Idle;
        unsigned probes{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        bearer.Connect(false, false);
        Check(probes == 1 && mock.create == 1 && mock.start == 1 && bearer.Healthy(), "coexistence");
        mock.data = Data::Mms;
        Check(bearer.Healthy(), "late MMS");
        mock.data = Data::IdleMms;
        Check(bearer.Healthy(), "MMS disconnected");
        mock.data = Data::Active;
        Check(bearer.Healthy(), "late data");
        mock.data = Data::Idle;
        Check(bearer.Healthy(), "data disconnected");
        mock.data = Data::Missing;
        Check(bearer.Healthy(), "data deleted");
        mock.data = role;
        Check(bearer.Close() && mock.remove == 1 && mock.stop == 1 && mock.data == role &&
              mock.other == Data::Idle && !mock.bad, "peer cleanup");
        bearer.VerifyIdle();
    }
    std::puts("PASS Internet or dedicated MMS and IMS in either order, CID zero, dormant objects and independent release");
    for (auto role : {Data::Reserved, Data::Unknown, Data::WrongFamily, Data::WrongPort,
                      Data::Suspended, Data::BadAddress, Data::StalePort, Data::StaleAddress, Data::BadType}) {
        Mock mock;
        mock.data = role;
        unsigned probes{};
        mock.onProbe = [&] { ++probes; return true; };
        Bearer bearer(running, mock.Runtime());
        Refused([&] { bearer.Connect(false, false); });
        Check(!probes && !mock.create && !mock.start && !mock.remove && !mock.stop && !mock.bad, "unsafe peer");
    }
    for (std::string_view kind : {"duplicate", "two", "offline", "unexplained", "probe", "alias",
                                  "create", "rejected", "malformed"}) {
        Mock mock;
        mock.data = kind == "unexplained" ? Data::Idle : Data::Active;
        if (kind == "two") mock.other = Data::Active;
        mock.duplicate = kind == "duplicate";
        mock.inconsistent = kind == "offline" || kind == "unexplained";
        mock.alias = kind == "alias";
        mock.race = kind == "create";
        mock.refuse = kind == "rejected";
        mock.malformed = kind == "malformed";
        unsigned probes{};
        mock.onProbe = [&] {
            ++probes;
            if (kind == "probe") mock.other = Data::Mms;
            return true;
        };
        Bearer bearer(running, mock.Runtime());
        Refused([&] { bearer.Connect(false, false); });
        bool activation = kind == "rejected" || kind == "malformed";
        bool created = activation || kind == "create";
        bool request = created || kind == "alias";
        Check(probes == unsigned(request || kind == "probe") && mock.create == unsigned(request) &&
              mock.start == unsigned(activation) && mock.remove == unsigned(created) &&
              mock.stop == unsigned(kind == "malformed") && !mock.connected && !mock.created &&
              !mock.bad && !std::filesystem::exists(mock.files.Path("at-bearer")), "peer race rollback");
    }
    for (bool replace : {false, true}) {
        Mock mock;
        mock.data = Data::Active;
        Bearer bearer(running, mock.Runtime());
        bearer.Connect(false, false);
        mock.replace = replace;
        mock.leak = !replace;
        Check(!bearer.Close() && mock.remove == unsigned(!replace) && mock.stop == unsigned(!replace) &&
              mock.data == Data::Active && !mock.bad, "wrong or incomplete cleanup");
    }
    std::puts("PASS unknown, duplicate and inconsistent peers, stale paths, activation rollback and release checks");
}

void Authentication() {
    for (std::string_view failure : {"none", "disconnected", "changed", "operator", "stopping"}) {
        for (bool during : {false, true}) {
            Mock mock;
            mock.data = Data::Active; // Keep modem state CONNECTED even after IMS loss.
            std::atomic<bool> stop{};
            Bearer bearer([&] { return stop.load(); }, mock.Runtime());
            auto change = [&] {
                if (failure == "disconnected") mock.connected = false;
                if (failure == "changed") mock.changed = true;
                if (failure == "operator") mock.operatorCode = "00102";
                if (failure == "stopping") stop = true;
            };
            mock.onChallenge = [&] { if (during) change(); };
            bearer.Connect(false, false);
            if (!during) change();
            std::array<std::uint8_t, 16> bytes{};
            auto result = bearer.Authenticate(bytes, bytes);
            Check(bool(result) == (failure == "none") &&
                  mock.challenges == unsigned(during || failure == "none"), "challenge escaped bearer");
            Check(bearer.Close() && mock.remove == 1 && !mock.bad, "authentication cleanup");
        }
    }
    std::puts("PASS bearer loss, P-CSCF or operator change and shutdown before or during a single challenge");
}

void MonitorIdentity() {
    using namespace std::chrono_literals;
    for (std::string_view failure : {"none", "owner", "operator", "registration", "disconnected",
                                     "handoff", "address", "post"}) {
        Mock mock;
        auto running = [] { return false; };
        Bearer bearer(running, mock.Runtime());
        bearer.Connect(false, false);
        mock.active = true;
        link::Clock::time_point now{};
        bool installed = true;
        unsigned changes = 0, checks = 0;
        Link network({
            .index = [] { return 9u; },
            .ip = [&](const link::Args& args) -> std::string {
                Check(std::find(args.begin(), args.end(), Device) != args.end(), "outside IMS");
                if (args[2] == "change") {
                    Check(args[1] == "addr" && args[3] == "2001:db8::4/128", "unexpected address");
                    changes++;
                    if (failure == "post") mock.ownerChanged = true;
                }
                return {};
            },
            .now = [&] { return now; },
            .solicit = [&](const in6_addr&, unsigned, const link::Stopping&, const in6_addr* active) {
                if (active) {
                    if (failure == "owner") mock.ownerChanged = true;
                    if (failure == "registration") mock.nonLte = true;
                    if (failure == "disconnected") mock.connected = false;
                    if (failure == "operator") mock.operatorCode = "00102";
                    if (failure == "handoff") mock.changed = true;
                    if (failure == "address") installed = false;
                }
                in6_addr addr{};
                Check(inet_pton(AF_INET6, "2001:db8::", &addr) == 1, "prefix");
                return link::Prefix{addr, 60};
            },
            .read = [](const std::string&) { return "0\n"; },
            .write = [](const std::string&, const std::string&) {},
        });
        Check(network.Configure(bearer.local, bearer.servers, running) == "2001:db8::4", "SLAAC address");
        now += 30s;
        auto result = network.Maintain(running, [&] {
            ++checks;
            return bearer.Healthy() && installed;
        });
        bool ok = failure == "none";
        Check(result == (ok ? Link::Maintenance::Renewed : Link::Maintenance::Lost) &&
              network.Usable() == ok, "stale session remained usable");
        Check(changes == (ok || failure == "post" ? 1u : 0u) && checks == changes + 2, "stale update");
        Check(network.Close() && bearer.Close() && !mock.bad, "cleanup");
    }
}
} // namespace

int main() {
    if (std::getenv("IMSD_TEST_DISCOVERY")) { DiscoveryTests(); return 0; }
    HandoffTests();
    MmsProfiles();
    Transport();
    Subscriptions();
    RetentionTests();
    Platforms();
    Registration();
    Lifecycle();
    Coexistence();
    Authentication();
    MonitorIdentity();
    std::puts("PASS MT6293 handoff, Gen93 controls, isolated GDBus lifecycle and renewal ownership");
}
