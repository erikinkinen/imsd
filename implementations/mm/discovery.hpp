// SPDX-License-Identifier: GPL-3.0-only
// Changes invalidate a candidate. Only a fresh read of the owner's state
// can select a modem. No state from a signal is used to activate a bearer.
#pragma once

#include <gio/gio.h>
#include "io.hpp"

namespace imsd::mm {

struct DiscoveryStopped {};
struct CardPeerMissing { bool notListening{}; };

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
    std::filesystem::path dir_, parentDir_;
    std::string basename_, handoffName_, cardName_;
    Fd notify_;
    int parent_{-1}, runtime_{-1};
    std::array<guint, 6> subscriptions_{};
    guint files_{}, stop_{}, debounce_{};
    bool changed_{}, stopped_{}, failed_{};

    void Changed(unsigned delay = 100);

    static void Signal(GDBusConnection*, const char*, const char*, const char*,
                       const char* member, GVariant* body, gpointer data);

    void WatchRuntime();

    void FileEvents();

public:
    Discovery(GDBusConnection* bus, const std::filesystem::path& handoff,
              const std::filesystem::path& card, int stopFd);

    ~Discovery();

    bool CardReady() const;

    void Wait(unsigned retryDelay = 0);
};

} // namespace imsd::mm
