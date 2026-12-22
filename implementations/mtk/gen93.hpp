// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <sys/types.h>

// Optional Gen93 management transport. The normal AT bearer never accesses
// debugfs. Each command is a one-shot operation for this modem session.
namespace imsd::mtk_soc::gen93 {

using Fields = std::map<std::string, std::string>;
bool HasActivation(const std::string& md1);
Fields ReadStatus(const std::string& md1, bool receiving = false);
void CheckReady(const Fields& f);
void Prepare(const std::string& md1, const std::function<bool()>& stopping,
             const std::function<void()>& checkCard);
char Activate(const std::string& md1, int peer, const std::function<bool()>& done);
void Connect(const std::string& md1, const std::string& path, const std::string& bearer,
             pid_t pid, const std::function<bool()>& stopping, const std::function<bool()>& ownsName,
             const std::function<void()>& connect);

} // namespace imsd::mtk_soc::gen93
