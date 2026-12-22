// SPDX-License-Identifier: GPL-3.0-only
#pragma once

namespace imsd::network {
// Only fixed milestones and three-digit SIP reply codes may leave imsd.
// The temporary file lives in the service's root-only runtime directory.
enum class RegistrationStep {
    Initial, Challenge, Card, Security, Protected, Accepted
};

void RecordStep(RegistrationStep step, int code = 0);
bool InstallState(const std::vector<std::string>& cmd);

} // namespace imsd::network
