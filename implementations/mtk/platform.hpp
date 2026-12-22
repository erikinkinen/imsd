// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include "mtk/mt6293.hpp"

namespace imsd::mtk_soc {

// Use one verified profile for the whole session, from the first modem
// check through address renewal and the removal of the final media route.
namespace Platform = mt6293;
namespace management = Platform::Management;
inline constexpr auto& Device = Platform::ImsDevice;

// Existing installations retain the original plugin and backend names.
// Neither alias authorizes another driver or changes the private MM ABI.
inline constexpr bool Backend(std::string_view name) {
    return name == "mtk-soc" || name == Platform::LegacyBackend;
}
inline constexpr bool Supports(std::string_view plugin, std::string_view driver) {
    return (plugin == "mtk-soc" || plugin == "mtk") && driver == Platform::Driver;
}

} // namespace imsd::mtk_soc
