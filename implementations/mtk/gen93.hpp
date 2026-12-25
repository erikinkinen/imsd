// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <sys/types.h>

// Optional Gen93 management transport. The normal AT bearer never accesses
// debugfs. Each command is a one-shot operation for this modem session.
namespace imsd::mtk_soc::gen93 {

using Fields = std::map<std::string, std::string>;

// Pin the reporting format across the card probe, the asynchronous
// ModemManager callback and the active bearer. Never fall back to totals
// if indexed evidence disappears between two snapshots.
struct Transport {
    std::string md1;
    bool indexed;

    explicit Transport(const std::string& path);

    Fields Status(bool receiving = false) const;
};

// Both request builders target the first subscription. ModemManager
// numbers slots from one and uses zero when no position was reported.
inline constexpr unsigned WireIndex = 0;
bool HasActivation(const std::string& md1);
void CheckSlot(unsigned primary);
void CheckSession(const Transport& transport, bool connected);
void Prepare(const Transport& transport, const std::function<bool()>& stopping,
             const std::function<void()>& checkCard);
char Activate(const Transport& transport, int peer, const std::function<bool()>& done);
void Connect(const Transport& transport, const std::string& path, const std::string& bearer,
             pid_t pid, const std::function<bool()>& stopping, const std::function<bool()>& ownsName,
             const std::function<void()>& connect);

} // namespace imsd::mtk_soc::gen93
