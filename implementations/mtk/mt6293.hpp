// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "mtk/gen93.hpp"

namespace imsd::mtk_soc::mt6293 {

// Only the MT6763 MD1 driver has been verified with this link layout.
// The driver's ABI stays fixed even when ModemManager changes its plugin
// name or reports a different manufacturer or product string.
namespace Management = gen93;

inline constexpr char LegacyBackend[] = "mt6293";
inline constexpr char CardSocket[] = "/run/mt6293-ims/card";
inline constexpr char HandoffFile[] = "/run/mt6293-ims/imsd.env";
inline constexpr char Driver[] = "mt6763-md1";
inline constexpr char Controls[] = "/sys/kernel/debug/mt6763-md1";
inline constexpr char ImsDevice[] = "ccmni-ims0";
inline constexpr unsigned ProxyCount = 2;
inline constexpr char Mapping[] = "ccmni_id";
inline constexpr unsigned MappingCount = 21;
inline constexpr char DataDevice[] = "ccmni0";
inline constexpr bool DataCid(int id) { return id >= 0 && id <= 10; }

} // namespace imsd::mtk_soc::mt6293
