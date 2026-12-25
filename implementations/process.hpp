// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®
#pragma once

namespace imsd {

struct ProcResult { int rc = -1; std::string out; };
ProcResult RunCapture(const std::vector<std::string>& argv);
int RunCmd(const std::vector<std::string>& argv);
std::string EnvOr(const char* key, std::string fallback);

} // namespace imsd
