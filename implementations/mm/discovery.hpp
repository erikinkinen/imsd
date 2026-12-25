// SPDX-License-Identifier: GPL-3.0-only
// Changes invalidate a candidate. Only a fresh read of the owner's state
// can select a modem. No state from a signal is used to activate a bearer.
#pragma once

#include <gio/gio.h>
#include "io.hpp"

namespace imsd::mm {

struct DiscoveryStopped {};

enum class Backend { MediaTek, Qmi };
struct Selection {
    Backend backend;
    std::string modem;
};

Selection DetectBackend(int stopFd, GDBusConnection* connection = nullptr);

// SIGTERM can arrive on a GDBus worker. Disarm before closing the
// descriptor and let any handler that already observed it finish.
class DiscoveryWake {
    static_assert(std::atomic<int>::is_always_lock_free && std::atomic<unsigned>::is_always_lock_free);
    static inline std::atomic<int> target_{-1};
    static inline std::atomic<unsigned> users_{};
    Fd wake_;

public:
    DiscoveryWake();
    ~DiscoveryWake();

    int Get() const { return wake_.fd; }

    static void Notify() noexcept;
};

class Discovery {
    GDBusConnection* bus_;
    std::array<guint, 7> subscriptions_{};
    guint stop_{}, debounce_{};
    bool changed_{}, stopped_{};

    void Changed();

    static void Signal(GDBusConnection*, const char*, const char*, const char*,
                       const char* member, GVariant* body, gpointer data);

public:
    Discovery(GDBusConnection* bus, int stopFd);

    ~Discovery();

    void Wait();
};

} // namespace imsd::mm
