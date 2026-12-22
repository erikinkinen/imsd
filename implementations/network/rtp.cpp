// SPDX-License-Identifier: GPL-3.0-only
#include <arpa/inet.h>
#include <unistd.h>

import std;

#include "network/rtp.hpp"

namespace imsd::network {

namespace {

void Require(bool ok) {
    if (!ok) throw std::runtime_error("IMS media setup failed");
}

sockaddr_in6 Endpoint(const std::string& address, int port) {
    sockaddr_in6 addr{};
    addr.sin6_family = AF_INET6;
    addr.sin6_port = htons(port);
    Require(inet_pton(AF_INET6, address.c_str(), &addr.sin6_addr) == 1);
    return addr;
}

int Bind(const std::string& device, const sockaddr_in6& local) {
    Fd sock(socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP));
    int one = 1;
    Require(sock.fd > STDERR_FILENO &&
            setsockopt(sock.fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) == 0 &&
            setsockopt(sock.fd, SOL_SOCKET, SO_BINDTODEVICE, device.c_str(), device.size() + 1) == 0 &&
            ::bind(sock.fd, reinterpret_cast<const sockaddr*>(&local), sizeof(local)) == 0);
    return std::exchange(sock.fd, -1);
}

} // namespace

Media::Media(Profile profile, System ops) : profile_(std::move(profile)), sys_(std::move(ops)) {
    if (!sys_.connect) sys_.connect = [](int fd, const sockaddr_in6& peer) {
        Require(::connect(fd, reinterpret_cast<const sockaddr*>(&peer), sizeof(peer)) == 0);
    };
}

Media::~Media() { Close(); }

std::string Media::SdpPeer(const std::string& text) {
    Require(text.find('\0') == std::string::npos);
    const auto addr = Endpoint(text, 0).sin6_addr;
    Require(link::Unicast(addr));
    return link::Address(addr);
}

int Media::Open(const Link& link, const std::string& local, const std::string& peer, int port) {
    Require(!link_ && link.Usable());
    Require(port >= 1024 && port <= 65535 && local != peer &&
            ValidAddress(local) && ValidAddress(peer));
    CheckFree(sys_.ip({"-6", "-N", "-o", "rule", "show"}), true);
    CheckFree(sys_.ip({"-6", "-N", "-o", "route", "show", "table", "all"}), false);

    const Args flow{"oif", link.Device(), "ipproto", "udp", "sport", std::to_string(profile_.port),
                    "dport", std::to_string(port)};
    Args rule{"-6", "rule", "add", "pref", profile_.priority, "from", local + "/128", "to", peer + "/128"};
    rule.insert(rule.end(), flow.begin(), flow.end());
    rule.insert(rule.end(), {"lookup", profile_.table});
    Args lookup{"-6", "-N", "-o", "route", "get", peer, "from", local};
    lookup.insert(lookup.end(), flow.begin(), flow.end());

    Require(link.Usable());
    auto endpoint = Endpoint(local, profile_.port);
    Fd sock(sys_.bind ? sys_.bind(endpoint) : Bind(link.Device(), endpoint));
    Require(sock.fd > STDERR_FILENO);
    link_ = &link;
    try {
        Apply({"-6", "route", "add", peer + "/128", "dev", link.Device(), "src", local, "table", profile_.table}, route_);
        Apply(std::move(rule), rule_);
        Verify(sys_.ip(lookup), local);
        sys_.connect(sock.fd, Endpoint(peer, port));
        Require(link.Usable());
        return std::exchange(sock.fd, -1);
    } catch (...) {
        if (!Close()) throw std::runtime_error("IMS media rollback failed");
        throw;
    }
}

bool Media::Close() noexcept {
    if (!link_) return true;
    // A policy rule survives device removal. The route vanishes with
    // the original interface and must not be deleted on its successor.
    auto remove = [&](Args& command, bool deviceBound) {
        if (command.empty()) return;
        try {
            if (!deviceBound || link_->Current()) sys_.ip(command);
            command.clear();
        } catch (...) {
            // Keep failed entries for a later cleanup attempt.
        }
    };
    remove(rule_, false);
    remove(route_, true);
    if (!rule_.empty() || !route_.empty()) return false;
    link_ = nullptr;
    return true;
}

// Read numeric, one-line iproute2 records. Compare whole fields so
// adjacent table numbers, prefixes and device names cannot match.
void Media::CheckFree(const std::string& text, bool rules) const {
    std::istringstream lines(text);
    for (std::string line; std::getline(lines, line);) {
        std::istringstream fields(line);
        std::string word;
        if (rules) {
            Require((fields >> word) && word.ends_with(':'));
            word.pop_back();
            Require(word != profile_.priority);
        }
        while (fields >> word) {
            if (word == "table" || word == "lookup")
                Require((fields >> word) && word != profile_.table);
        }
    }
}

void Media::Verify(const std::string& result, const std::string& local) const {
    std::istringstream lines(result);
    std::string line, extra;
    Require(std::getline(lines, line) && !std::getline(lines, extra));
    std::istringstream fields(line);
    bool table = false, device = false, source = false;
    for (std::string word; fields >> word;) {
        if (word == "table") {
            Require(!table && (fields >> word) && word == profile_.table);
            table = true;
        } else if (word == "dev") {
            Require(!device && (fields >> word) && word == link_->Device());
            device = true;
        } else if (word == "src") {
            Require(!source && (fields >> word) && word == local);
            source = true;
        }
    }
    Require(table && device && source);
}

void Media::Apply(Args command, Args& undo) {
    Require(link_->Usable());
    Args deletion = command;
    deletion[2] = "del";
    sys_.ip(command);
    undo = std::move(deletion);
}

} // namespace imsd::network
