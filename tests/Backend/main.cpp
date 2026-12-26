// SPDX-License-Identifier: GPL-3.0-only
// Exercise the daemon's QMI backend with synthetic card and network replies.
// All child processes use a private PATH containing only the three stubs.
#include <cstdlib>
#include <sys/stat.h>

import std;
import Imsd;

#include "qcom/backend.hpp"

namespace {

void Check(bool ok, const char* message) {
    if (!ok) throw std::runtime_error(message);
}

// The helpers run synchronously. Match their arguments in order, including
// the channel close on a failed exchange. No shell is used to parse arguments.
class Commands {
    std::filesystem::path dir_;
    unsigned step_{};

public:
    Commands() {
        char path[] = "./imsd-backend-XXXXXX";
        Check(mkdtemp(path) != nullptr, "temporary command directory");
        dir_ = std::filesystem::absolute(path);
        Check(setenv("PATH", dir_.c_str(), 1) == 0, "private command search path");
        for (auto tool : {"qmicli", "mmcli", "ip"}) {
            auto file = dir_ / tool;
            std::ofstream stub(file);
            stub << R"sh(#!/bin/sh
set -eu
n=0
if [ -f "$PATH/count" ]; then read -r n < "$PATH/count"; fi
n=$((n + 1))
echo "$n" > "$PATH/count"
printf '%s %s\n' "${0##*/}" "$*" > "$PATH/got$n"
while IFS= read -r line; do printf '%s\n' "$line"; done < "$PATH/reply$n"
)sh";
            stub.close();
            Check(stub && chmod(file.c_str(), 0700) == 0, "executable command fixture");
        }
    }

    ~Commands() {
        std::error_code ec;
        std::filesystem::remove_all(dir_, ec);
    }

    void Expect(std::string_view args, std::string_view reply = {}) {
        ++step_;
        std::ofstream(dir_ / std::format("reply{}", step_)) << reply << '\n';
        expected_.emplace_back(args);
    }

    void Verify() const {
        unsigned count{};
        std::ifstream(dir_ / "count") >> count;
        Check(count == step_, "unexpected number of helper invocations");
        for (unsigned i = 1; i <= count; ++i) {
            std::ifstream file(dir_ / std::format("got{}", i));
            std::string line;
            Check(std::getline(file, line) && line == expected_[i - 1], "unexpected helper arguments");
        }
    }

private:
    std::vector<std::string> expected_;
};

void Selection(Commands& commands, imsd::Backend& backend) {
    constexpr auto status = R"(Slot [1]:
Application type: 'isim (5)'
Application state: 'detected'
A0:01
Slot [2]:
Application type: 'usim (2)'
Application state: 'ready'
A0:02
Application type: 'isim (5)'
Application state: 'detected'
A0:04)";
    auto ready = [&] {
        commands.Expect("qmicli -d qrtr://0 --uim-get-card-status", status);
        commands.Expect("mmcli -m any", "primary sim path: /test/SIM/2\nequipment id: 000000000000000");
        commands.Expect("mmcli -i /test/SIM/2", "imsi: 001010000000000\noperator id: 00101");
    };
    unsetenv("ISIM");
    ready();
    auto sub = backend.Subscriber();
    Check(sub.usim && sub.usim->slot == 2 && sub.usim->aid == "A002", "ready USIM");
    Check(sub.isim && sub.isim->aid == "A004", "ISIM on the selected slot");
    Check(sub.sim.imsi == "001010000000000" && sub.sim.mcc == "001" &&
          sub.sim.mnc == "01" && sub.equipment == "000000000000000", "subscription identity");
    Check(setenv("ISIM", "0", 1) == 0, "disable ISIM");
    ready();
    Check(!backend.Subscriber().isim, "ISIM override");
    commands.Expect("mmcli -m any --location-get", "fixture");
    auto result = backend.ReadModem("--location-get");
    Check(result.rc == 0 && result.out == "fixture\n", "modem query");

    auto refused = [&] {
        try { backend.Subscriber(); }
        catch (const std::runtime_error&) { return; }
        throw std::logic_error("accepted missing subscriber information");
    };
    commands.Expect("qmicli -d qrtr://0 --uim-get-card-status", "Slot [1]: absent");
    refused();
    commands.Expect("qmicli -d qrtr://0 --uim-get-card-status", status);
    commands.Expect("mmcli -m any", "no primary SIM");
    refused();
    commands.Verify();
}

void Card(Commands& commands, imsd::Backend& backend) {
    auto qmi = [&](std::string_view arg, std::string_view reply = {}) {
        commands.Expect(std::format("qmicli -d qrtr://0 --uim-{}", arg), reply);
    };
    const std::string authenticate = "send-apdu=2,4,408800812210" + std::string(32, '1') +
                                     "10" + std::string(32, '2');
    std::vector<std::uint8_t> rand(16, 0x11), autn(16, 0x22);
    std::string why;
    qmi("open-logical-channel=2,A002", "completed: 4");
    qmi(authenticate, "completed: 61:28");
    qmi("send-apdu=2,4,40c0000028", "completed: DB040102030410" + std::string(32, 'A') +
                                    "10" + std::string(32, 'B') + "9000");
    qmi("close-logical-channel=2,4");
    auto answer = backend.Authenticate(2, "A002", rand, autn, why);
    Check(answer && answer->res == std::vector<std::uint8_t>({1, 2, 3, 4}) &&
          answer->ck == std::vector<std::uint8_t>(16, 0xaa) &&
          answer->ik == std::vector<std::uint8_t>(16, 0xbb), "AUTHENTICATE with GET RESPONSE");
    qmi("open-logical-channel=2,A002", "completed: 4");
    qmi(authenticate, "completed: 90");
    qmi("close-logical-channel=2,4");
    Check(!backend.Authenticate(2, "A002", rand, autn, why) && !why.empty(), "truncated answer");
    qmi("open-logical-channel=2,A002", "completed: invalid");
    Check(!backend.Authenticate(2, "A002", rand, autn, why), "invalid channel");

    qmi("open-logical-channel=2,A004", "completed: 1");
    auto read = [&](std::string_view file, std::string_view command, std::string_view value) {
        qmi(std::format("send-apdu=2,1,01a40004{}", file), "completed: 90:00");
        std::string contents = std::format("completed: 80{:02x}", value.size());
        for (unsigned char c : value) contents += std::format("{:02x}", c);
        qmi(std::format("send-apdu=2,1,{}", command), contents + "9000");
    };
    read("026f02", "01b0000000", "alice@ims.example");
    read("026f03", "01b0000000", "ims.example");
    read("026f04", "01b2010400", "sip:alice@ims.example");
    qmi("close-logical-channel=2,1");
    auto derived = imsd::aka::MakeIdentity("001010000000000", "001", "01");
    auto identity = backend.ReadIsimIdentity(2, {"A004", "detected"}, derived, why);
    Check(identity && identity->impi == "alice@ims.example" && identity->domain == "ims.example" &&
          identity->impu == "sip:alice@ims.example", "ISIM identity");
    qmi("read-record=file=0x3F00-0x7FFF-0x6F42,record-number=1",
        "Read result: ED" + std::string(24, 'F') + "03912143" + std::string(16, 'F') + "FFFFA9");
    auto smsp = backend.ReadSmsp();
    Check(smsp && smsp->scNumber == "+1234" && smsp->validity == 0xa9, "SIM message parameters");
    commands.Verify();
}

void Media(Commands& commands, imsd::Backend& backend) {
    unsetenv("DEV");
    unsetenv("RTP_PORT");
    Check(backend.Interface() == "qmapmux0.0" && backend.MediaPort() == 50004, "default device and port");
    Check(setenv("DEV", "test0", 1) == 0 && setenv("RTP_PORT", "50123", 1) == 0, "media overrides");
    Check(backend.Interface() == "test0" && backend.MediaPort() == 50123, "configured device and port");
    std::atomic<bool> stop{false};
    auto launch = [&](std::string local, std::string peer) {
        imsd::engine::MediaLeg leg;
        leg.remoteIp = peer;
        leg.remotePort = 50006;
        leg.payloadType = 97;
        auto media = backend.PrepareMedia(leg, "imsd-media", local, 50123, "out", stop);
        Check(media && media->argv == std::vector<std::string>{
            "imsd-media", local, "50123", peer, "50006", "97", "86400", "out"}, "media arguments");
    };
    commands.Expect("ip -6 route replace 2001:db8::2 dev test0");
    launch("2001:db8::1", "2001:db8::2");
    commands.Expect("ip route replace 192.0.2.2 dev test0");
    launch("192.0.2.1", "192.0.2.2");
    commands.Verify();
}

} // namespace

int main() {
    try {
        Commands commands;
        imsd::qcom::Backend backend;
        Check(backend.RetainsBearerOnSuspend(), "QMI keeps registration wake alarms");
        Selection(commands, backend);
        Card(commands, backend);
        Media(commands, backend);
        std::puts("PASS QMI SIM selection, card exchanges, invalid responses and media routing");
    } catch (const std::exception& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
