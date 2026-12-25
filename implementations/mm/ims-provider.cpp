// SPDX-License-Identifier: GPL-3.0-only

#include <gio/gio.h>

import std;
import Imsd;

#include "mm/ims-provider.hpp"

namespace imsd::provider {

constexpr char Xml[] = R"xml(
<node>
  <interface name="org.freedesktop.ModemManager1.IMSProvider">
    <method name="GetStatus"><arg type="a{sv}" name="status" direction="out"/></method>
    <method name="GetCalls"><arg type="aa{sv}" name="calls" direction="out"/></method>
    <method name="Dial">
      <arg type="s" name="number" direction="in"/>
      <arg type="s" name="uni" direction="out"/>
    </method>
    <method name="Accept"><arg type="s" name="uni" direction="in"/></method>
    <method name="HangUp"><arg type="s" name="uni" direction="in"/></method>
    <method name="SetHeld">
      <arg type="s" name="uni" direction="in"/>
      <arg type="b" name="held" direction="in"/>
    </method>
    <method name="SendDtmf">
      <arg type="s" name="uni" direction="in"/>
      <arg type="s" name="tones" direction="in"/>
    </method>
    <signal name="Changed"/>
  </interface>
</node>)xml";

bool NormalNumber(std::string_view number) {
    if (number.starts_with('+')) number.remove_prefix(1);
    return number.size() >= 5 && number.size() <= 15 && number.find_first_not_of("0123456789") == std::string_view::npos;
}

void Provider::Stop() {
    active_ = false;
    if (watch_) g_bus_unwatch_name(std::exchange(watch_, 0));
    if (owner_) g_bus_unown_name(std::exchange(owner_, 0));
    if (object_) g_dbus_connection_unregister_object(bus_, std::exchange(object_, 0));
    g_clear_object(&bus_);
}

void Provider::Lost() {
    Stop();
    lost_();
}

void Provider::Deny(GDBusMethodInvocation* inv) {
    g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.AccessDenied",
                                               "Only the current ModemManager owner may use this provider");
}

void Provider::Method(GDBusConnection* bus, const char* sender, const char*, const char*, const char*,
                   GVariant*, GDBusMethodInvocation* inv, gpointer data) {
    auto& self = *static_cast<Provider*>(data);
    if (!self.active_ || !sender || sender != self.manager_) return Deny(inv);
    // The owner can relinquish the name without closing its connection.
    // Check the bus itself, including on reads and calls addressed to
    // our unique name. No synchronous round trip on the main loop.
    struct Check {
        std::weak_ptr<Provider> provider;
        GDBusMethodInvocation* invocation;
    };
    g_dbus_connection_call(bus, "org.freedesktop.DBus", "/org/freedesktop/DBus",
        "org.freedesktop.DBus", "GetNameOwner", g_variant_new("(s)", Manager),
        G_VARIANT_TYPE("(s)"), G_DBUS_CALL_FLAGS_NO_AUTO_START, 2000, nullptr,
        [](GObject* source, GAsyncResult* result, gpointer data) {
            std::unique_ptr<Check> check(static_cast<Check*>(data));
            auto* inv = check->invocation;
            auto self = check->provider.lock();
            GVariant* answer = g_dbus_connection_call_finish(G_DBUS_CONNECTION(source), result, nullptr);
            if (!answer) return Deny(inv);
            const char* owner;
            g_variant_get(answer, "(&s)", &owner);
            bool allowed = self && self->active_ && self->manager_ == owner;
            g_variant_unref(answer);
            if (!allowed) return Deny(inv);
            self->Dispatch(inv);
        }, new Check{self.weak_from_this(), inv});
}

void Provider::AddCall(GVariantBuilder& list, const CallInfo& call) {
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE_VARDICT);
    g_variant_builder_add(&b, "{sv}", "uni", g_variant_new_string(call.uni.c_str()));
    g_variant_builder_add(&b, "{sv}", "number", g_variant_new_take_string(g_utf8_make_valid(call.number.c_str(), -1)));
    g_variant_builder_add(&b, "{sv}", "direction", g_variant_new_string(call.direction.c_str()));
    g_variant_builder_add(&b, "{sv}", "state", g_variant_new_string(call.state.c_str()));
    g_variant_builder_add(&b, "{sv}", "reason", g_variant_new_string(call.reason.c_str()));
    g_variant_builder_add_value(&list, g_variant_builder_end(&b));
}

void Provider::Dispatch(GDBusMethodInvocation* inv) {
    std::string_view method = g_dbus_method_invocation_get_method_name(inv);
    auto params = g_dbus_method_invocation_get_parameters(inv);
    if (method == "GetStatus") {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE_VARDICT);
        g_variant_builder_add(&b, "{sv}", "modem", g_variant_new_object_path(modem_.c_str()));
        g_variant_builder_add(&b, "{sv}", "registered", g_variant_new_boolean(engine_.VoiceAvailable()));
        return g_dbus_method_invocation_return_value(inv, g_variant_new("(a{sv})", &b));
    }
    if (method == "GetCalls") {
        GVariantBuilder b;
        g_variant_builder_init(&b, G_VARIANT_TYPE("aa{sv}"));
        for (const auto& [uni, call] : calls_) {
            if (hold_ && hold_->uni == uni && call.state == "active") {
                auto view = call;
                if (hold_->held) view.state = "held";
                view.reason = hold_->reason;
                AddCall(b, view);
            } else AddCall(b, call);
        }
        if (pending_) AddCall(b, *pending_);
        return g_dbus_method_invocation_return_value(inv, g_variant_new("(aa{sv})", &b));
    }
    if (method == "Dial") {
        const char* number;
        g_variant_get(params, "(&s)", &number);
        if (!NormalNumber(number) || engine_.Emergency(number))
            return g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.InvalidArgs", "Expected an ordinary telephone number");
        if (!engine_.VoiceAvailable() || !calls_.empty() || pending_)
            return g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.Failed", "IMS voice unavailable or busy");
        pending_ = CallInfo{engine_.DialRegistered(number), number, "dialing", "outgoing"};
        g_dbus_method_invocation_return_value(inv, g_variant_new("(s)", pending_->uni.c_str()));
        Changed();
        return;
    }
    const char* uni;
    g_variant_get_child(params, 0, "&s", &uni);
    auto it = calls_.find(uni);
    const CallInfo* call = it != calls_.end() ? &it->second :
                           pending_ && pending_->uni == uni ? &*pending_ : nullptr;
    const bool held = hold_ && hold_->uni == uni && hold_->held;
    const bool pending = hold_ && hold_->uni == uni && hold_->pending;
    if (!call || call->state == "terminated" || (method == "Accept" && call->state != "incoming") ||
        (method == "SendDtmf" && (call->state != "active" || held || pending)))
        return g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.Failed", "No such call in the required state");
    if (method == "Accept") engine_.Accept(uni);
    else if (method == "HangUp") engine_.HangUp(uni);
    else if (method == "SetHeld") {
        gboolean requested;
        g_variant_get_child(params, 1, "b", &requested);
        if (pending || call->state != "active" || held == bool(requested))
            return g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.Failed", "Invalid hold transition");
        // A retry must not see the previous failure on the first read
        // after this acknowledgment, even if the engine is still busy.
        hold_ = Hold{uni, held, true, held ? "held" : "accepted"};
        engine_.SetHeld(uni, requested);
    }
    else if (method == "SendDtmf") {
        const char* tones;
        g_variant_get_child(params, 1, "&s", &tones);
        std::string_view keys = tones;
        if (keys.empty() || keys.size() > engine::DtmfMaxTones || keys.find_first_not_of("0123456789*#ABCDabcd") != keys.npos)
            return g_dbus_method_invocation_return_dbus_error(inv, "org.freedesktop.DBus.Error.InvalidArgs", "Invalid DTMF sequence");
        engine_.SendDtmf(uni, tones);
    }
    g_dbus_method_invocation_return_value(inv, nullptr);
}

void Provider::Appeared(GDBusConnection* bus, const char*, const char* owner, gpointer data) {
    auto& self = *static_cast<Provider*>(data);
    if (!self.manager_.empty() && self.manager_ != owner) return self.Lost();
    self.manager_ = owner;
    static const GDBusInterfaceVTable table = {Method, nullptr, nullptr, {}};
    auto* node = g_dbus_node_info_new_for_xml(Xml, nullptr);
    if (!node) return self.Lost();
    self.object_ = g_dbus_connection_register_object(bus, Path, node->interfaces[0], &table, data, nullptr, nullptr);
    g_dbus_node_info_unref(node);
    if (!self.object_) return self.Lost();
    self.owner_ = g_bus_own_name_on_connection(bus, Name, G_BUS_NAME_OWNER_FLAGS_DO_NOT_QUEUE,
        [](GDBusConnection*, const char*, gpointer data) {
            static_cast<Provider*>(data)->active_ = true;
            std::println(std::cerr, "imsd: ModemManager IMS provider ready");
        },
        [](GDBusConnection*, const char*, gpointer data) { static_cast<Provider*>(data)->Lost(); },
        data, nullptr);
}

void Provider::Start(GDBusConnection* bus) {
    if (!g_variant_is_object_path(modem_.c_str()) || !modem_.starts_with("/org/freedesktop/ModemManager1/Modem/"))
        return Lost();
    bus_ = G_DBUS_CONNECTION(g_object_ref(bus));
    watch_ = g_bus_watch_name_on_connection(bus, Manager, G_BUS_NAME_WATCHER_FLAGS_NONE, Appeared,
        [](GDBusConnection*, const char*, gpointer data) { static_cast<Provider*>(data)->Lost(); },
        this, nullptr);
}

bool Provider::HoldResult(const std::string& uni, const std::string& state, const std::string& reason) {
    if (reason != "held" && reason != "resumed" && reason != "hold-failed" && reason != "resume-failed")
        return false;
    if (hold_ && hold_->pending && hold_->uni == uni) {
        hold_ = Hold{uni, state == "held", false, reason};
        Changed();
    }
    return true;
}

void Provider::Changed() {
    if (pending_ && calls_.contains(pending_->uni)) pending_.reset();
    if (hold_ && (!calls_.contains(hold_->uni) || calls_.at(hold_->uni).state != "active")) hold_.reset();
    if (active_) g_dbus_connection_emit_signal(bus_, manager_.c_str(), Path, Name, "Changed", nullptr, nullptr);
}

} // namespace imsd::provider
