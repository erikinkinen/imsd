// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

/*
ImsdBus — the polkit gate for call control and messaging.

Local clients can reach net.catcrafts.IMS1. The Voice action gates call
control. The Messaging action gates sending, subscribing to message
signals and listing or deleting stored messages. By default polkit
allows the active local session and root. See packaging/net.catcrafts.IMS1.policy.

Status, call lists and call signals remain public. Only admitted
subscribers receive message signals. Submission results also reach
the connection that called Send.

GLib, so not part of the GLib-free imsd-core.
*/

module;
#include <gio/gio.h>
export module ImsdBus;
import std;

namespace imsd::bus {

// CheckAuthorization's AllowUserInteraction, as ModemManager passes it: a
// rule an administrator sets to auth_self prompts through the session's
// polkit agent.
constexpr guint32 AllowUserInteraction = 1;

struct Pending {
    GDBusMethodInvocation* inv;
    GDBusInterfaceMethodCallFunc body;
    const char* deniedError;
    void (*log)(std::string_view);
    const char* action;
};

void OnCheck(GObject* src, GAsyncResult* res, gpointer data) {
    std::unique_ptr<Pending> p(static_cast<Pending*>(data));
    GDBusMethodInvocation* inv = p->inv;
    GError* err = nullptr;
    GVariant* r = g_dbus_connection_call_finish(G_DBUS_CONNECTION(src), res, &err);
    gboolean authorized = FALSE;
    gboolean challenge = FALSE;
    if (r) {
        GVariant* details = nullptr;
        g_variant_get(r, "((bb@a{ss}))", &authorized, &challenge, &details);
        g_variant_unref(details);
        g_variant_unref(r);
    }
    if (authorized) {
        p->body(g_dbus_method_invocation_get_connection(inv), g_dbus_method_invocation_get_sender(inv),
                g_dbus_method_invocation_get_object_path(inv), g_dbus_method_invocation_get_interface_name(inv),
                g_dbus_method_invocation_get_method_name(inv), g_dbus_method_invocation_get_parameters(inv), inv,
                g_dbus_method_invocation_get_user_data(inv));
        return;
    }
    std::string why = err ? std::format("{}: polkit did not answer: {}", g_dbus_method_invocation_get_sender(inv), err->message)
                          : std::format("{} is not authorized for {}", g_dbus_method_invocation_get_sender(inv), p->action);
    p->log(std::format("{} refused: {}", g_dbus_method_invocation_get_method_name(inv), why));
    g_dbus_method_invocation_return_dbus_error(inv, p->deniedError, why.c_str());
    if (err) g_error_free(err);
}

}  // namespace imsd::bus

export namespace imsd::bus {

// The polkit actions: call control, and messaging — sending a short
// message over IP, subscribing to the message signals, listing and
// deleting the stored ones.
inline constexpr char VoiceAction[] = "net.catcrafts.IMS1.Voice";
inline constexpr char MessagingAction[] = "net.catcrafts.IMS1.Messaging";

// Off for a --session run: the session bus has no polkit, and its callers
// are the owner's own processes.
inline bool AuthorizeCalls = true;

// Run `body` for the call `inv` once polkit allows its sender `action`
// (net.catcrafts.IMS1.Voice unless told otherwise); otherwise answer
// `deniedError` and log why. The check is asynchronous — nothing else on
// the main loop waits for it.
void Authorize(GDBusMethodInvocation* inv, GDBusInterfaceMethodCallFunc body, const char* deniedError, void (*log)(std::string_view), const char* action = VoiceAction) {
    GVariantBuilder subject;
    g_variant_builder_init(&subject, G_VARIANT_TYPE("a{sv}"));
    g_variant_builder_add(&subject, "{sv}", "name", g_variant_new_string(g_dbus_method_invocation_get_sender(inv)));
    GVariantBuilder details;
    g_variant_builder_init(&details, G_VARIANT_TYPE("a{ss}"));
    g_dbus_connection_call(g_dbus_method_invocation_get_connection(inv), "org.freedesktop.PolicyKit1",
                           "/org/freedesktop/PolicyKit1/Authority", "org.freedesktop.PolicyKit1.Authority",
                           "CheckAuthorization",
                           g_variant_new("((sa{sv})sa{ss}us)", "system-bus-name", &subject, action, &details, AllowUserInteraction, ""),
                           G_VARIANT_TYPE("((bba{ss}))"), G_DBUS_CALL_FLAGS_NONE, G_MAXINT, nullptr, OnCheck,
                           new Pending{ inv, body, deniedError, log, action });
}

// A vtable method handler for `Body` that lets `IsRead` methods through and
// puts every other method — call control, and anything added later — behind
// Authorize for `Action` (the Voice action unless the interface names its
// own, as the Messaging interface does).
template <GDBusInterfaceMethodCallFunc Body, bool (*IsRead)(std::string_view), const char* DeniedError, void (*Log)(std::string_view), const char* Action = VoiceAction>
void Gated(GDBusConnection* conn, const gchar* sender, const gchar* path, const gchar* iface, const gchar* method, GVariant* params, GDBusMethodInvocation* inv, gpointer user) {
    if (!AuthorizeCalls || IsRead(method)) {
        Body(conn, sender, path, iface, method, params, inv, user);
        return;
    }
    Authorize(inv, Body, DeniedError, Log, Action);
}

}  // namespace imsd::bus
