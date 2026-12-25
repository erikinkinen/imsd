// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileCopyrightText: Copyright (C) 2026 Catcrafts®

import std;
import Imsd;

#include "mm/subscriber.hpp"

namespace imsd::mm {

Subscription PrimarySubscription() {
    auto modem = RunCapture({"mmcli", "-m", "any"});
    auto simPath = aka::ParsePrimarySimPath(modem.out);
    if (!simPath) throw std::runtime_error("no primary SIM path");
    auto siminfo = RunCapture({"mmcli", "-i", *simPath});
    auto info = aka::ParseSimInfo(siminfo.out);
    if (!info) throw std::runtime_error("SIM IMSI/operator not found");
    return {std::move(*info), aka::ParseEquipmentId(modem.out), {}, {}};
}

} // namespace imsd::mm
