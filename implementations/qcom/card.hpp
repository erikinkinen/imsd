// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®
#pragma once

namespace imsd::qcom::card {

std::optional<imsd::aka::Identity> ReadIsimIdentity(int slot, const imsd::aka::IsimApp& app, const imsd::aka::Identity& derived, std::string& why);
std::optional<imsd::aka::AkaResult> Authenticate(int slot, const std::string& aid, std::span<const std::uint8_t> rand16, std::span<const std::uint8_t> autn16, std::string& what);
std::optional<sms::SmsParameters> ReadSmsp();

} // namespace imsd::qcom::card
