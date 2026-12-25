// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <gio/gio.h>

namespace imsd {

struct CallInfo {
    std::string uni, number, state, reason;
    std::int64_t startedAt = 0;
    std::int64_t answeredAt = 0;
    std::string direction = "outgoing";
};

namespace provider {

inline constexpr char Manager[] = "org.freedesktop.ModemManager1";
inline constexpr char Name[] = "org.freedesktop.ModemManager1.IMSProvider";
inline constexpr char Path[] = "/org/freedesktop/ModemManager1/IMSProvider";
bool NormalNumber(std::string_view number);

// A missing lifetime follows the engine's refresh rule. An explicit zero
// withdraws the binding even though both read as zero in the legacy status.
inline double GrantDeadline(double now, std::optional<long> expires, long previous) {
    long seconds = expires.value_or(previous ? previous : 3600);
    return seconds > 0 ? now + seconds : 0;
}

class VoiceControl {
public:
    virtual ~VoiceControl() = default;
    virtual bool VoiceAvailable() const = 0;
    virtual bool Emergency(std::string_view number) const = 0;
    virtual std::string DialRegistered(const std::string& number) = 0;
    virtual void Accept(const std::string& uni) = 0;
    virtual void HangUp(const std::string& uni) = 0;
    virtual void SetHeld(const std::string& uni, bool held) = 0;
    virtual void SendDtmf(const std::string& uni, const std::string& tones) = 0;
};

// The bus name and the modem path belong to the same ModemManager instance
// for the life of the bearer. A replacement could reuse the object path.
class Provider : public std::enable_shared_from_this<Provider> {
    VoiceControl& engine_;
    const std::map<std::string, CallInfo>& calls_;
    std::string modem_, manager_;
    std::function<void()> lost_;
    GDBusConnection* bus_ = nullptr;
    guint watch_ = 0, object_ = 0, owner_ = 0;
    bool active_ = false;
    // Dial returns before the engine posts CallAdded. A GetCalls between
    // them must already contain the new token, and HangUp must reach it.
    std::optional<CallInfo> pending_;
    // IMS1 keeps the established dialog active throughout hold. Only
    // the provider sees the re-INVITE result and the held state.
    struct Hold {
        std::string uni;
        bool held, pending;
        std::string reason;
    };
    std::optional<Hold> hold_;

    void Stop();

    void Lost();

    static void Deny(GDBusMethodInvocation* inv);

    static void Method(GDBusConnection* bus, const char* sender, const char*, const char*, const char*,
                       GVariant*, GDBusMethodInvocation* inv, gpointer data);

    static void AddCall(GVariantBuilder& list, const CallInfo& call);

    void Dispatch(GDBusMethodInvocation* inv);

    static void Appeared(GDBusConnection* bus, const char*, const char* owner, gpointer data);

public:
    Provider(VoiceControl& engine, const std::map<std::string, CallInfo>& calls, std::string modem,
             std::string manager, std::function<void()> lost)
        : engine_(engine), calls_(calls), modem_(std::move(modem)), manager_(std::move(manager)), lost_(std::move(lost)) {}
    Provider(const Provider&) = delete;
    Provider& operator=(const Provider&) = delete;
    ~Provider() { Stop(); }

    void Start(GDBusConnection* bus);

    bool HoldResult(const std::string& uni, const std::string& state, const std::string& reason);

    void Changed();
};

} // namespace provider
} // namespace imsd
