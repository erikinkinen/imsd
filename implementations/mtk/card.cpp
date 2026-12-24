// SPDX-License-Identifier: GPL-3.0-only

#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

import std;
import Imsd;

#include "mtk/card.hpp"
#include "mtk/platform.hpp"

namespace imsd::mtk_soc {

std::optional<std::vector<std::uint8_t>> Card::Exchange(std::span<const std::uint8_t> request,
                                                        unsigned expected, Retry* retry) const {
    if (retry) *retry = Retry::Never;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    constexpr auto& path = Platform::CardSocket;
    static_assert(sizeof(path) <= sizeof(address.sun_path));
    std::memcpy(address.sun_path, path, sizeof(path));
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    if (fd < 0) return std::nullopt;
    struct Guard {
        int fd;
        ~Guard() { close(fd); }
    } guard{fd};
    timeval timeout{20, 0};
    ucred peer{};
    socklen_t len = sizeof(peer);
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout))) return std::nullopt;
    if (connect_(fd, reinterpret_cast<sockaddr*>(&address), sizeof(address))) {
        if (retry && errno == ECONNREFUSED) *retry = Retry::Listener;
        if (retry && (errno == ENOENT || errno == ENOTDIR)) *retry = Retry::OnChange;
        return std::nullopt;
    }
    if (getsockopt_(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) ||
        len != sizeof(peer) || peer.uid != 0) return std::nullopt;
    // A stale listener can survive a bus name change. Once a send
    // is attempted, even an ambiguous error is final for this probe.
    if (expected && (peer.pid <= 0 || static_cast<unsigned>(peer.pid) != expected)) {
        if (retry) *retry = Retry::OnChange;
        return std::nullopt;
    }
    if (send(fd, request.data(), request.size(), MSG_NOSIGNAL) != static_cast<ssize_t>(request.size()))
        return std::nullopt;

    std::array<std::uint8_t, 259> reply{};
    auto n = recv(fd, reply.data(), reply.size(), MSG_TRUNC);
    if (n < 1 || n > static_cast<ssize_t>(reply.size()) || reply[0]) {
        explicit_bzero(reply.data(), reply.size());
        return std::nullopt;
    }
    std::vector<std::uint8_t> result(reply.begin() + 1, reply.begin() + n);
    explicit_bzero(reply.data(), reply.size());
    return result;
}

bool Card::Probe(unsigned expected, Retry* retry) const {
    constexpr std::array<std::uint8_t, 1> request{1};
    auto reply = Exchange(request, expected, retry);
    return reply && reply->empty();
}

std::optional<imsd::aka::AkaResult> Card::Authenticate(std::span<const std::uint8_t> challenge,
                                                       std::span<const std::uint8_t> token,
                                                       unsigned expected) const {
    if (challenge.size() != 16 || token.size() != 16) return std::nullopt;
    std::array<std::uint8_t, 33> request{2};
    std::copy(challenge.begin(), challenge.end(), request.begin() + 1);
    std::copy(token.begin(), token.end(), request.begin() + 17);
    auto reply = Exchange(request, expected);
    explicit_bzero(request.data(), request.size());
    if (!reply) return std::nullopt;
    auto answer = imsd::aka::ParseApduAnswer(*reply);
    explicit_bzero(reply->data(), reply->size());
    if (!answer) return std::nullopt;
    auto result = imsd::aka::ParseAkaResponse(*answer);
    explicit_bzero(answer->data.data(), answer->data.size());
    return result;
}

} // namespace imsd::mtk_soc
