// SPDX-License-Identifier: GPL-3.0-only
// Substitute one end of a synthetic packet socket. No card or bus access.
#include <cassert>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

import std;
import Imsd;

#include "mtk/card.hpp"

namespace {
int pairfd[2];
bool trusted = false;
int connectFailure{};

constexpr auto OpenPeer = [](int fd, const sockaddr* addr, socklen_t len) {
    auto un = reinterpret_cast<const sockaddr_un*>(addr);
    assert(len == sizeof(*un) && un->sun_family == AF_UNIX);
    assert(std::string_view(un->sun_path) == "/run/mt6293-ims/card");
    if (connectFailure) {
        errno = connectFailure;
        return -1;
    }
    return dup2(pairfd[0], fd) < 0 ? -1 : 0;
};

constexpr auto ReadOption = [](int fd, int level, int name, void* value, socklen_t* len) {
    assert(level == SOL_SOCKET && name == SO_PEERCRED && *len == sizeof(ucred));
    int rc = ::getsockopt(fd, level, name, value, len);
    static_cast<ucred*>(value)->uid = trusted ? 0 : 1;
    return rc;
};
} // namespace

int main() {
    using namespace imsd::mtk_soc;
    const Card card(OpenPeer, ReadOption);
    assert(socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pairfd) == 0);
    std::uint8_t bytes[64] = {};
    assert(send(pairfd[1], bytes, 1, 0) == 1);
    assert(!card.Probe());
    assert(recv(pairfd[1], bytes, sizeof(bytes), MSG_DONTWAIT) < 0);
    trusted = true;
    Card::Retry retry{};
    connectFailure = ECONNREFUSED;
    assert(!card.Probe(getpid(), &retry) && retry == Card::Retry::Listener);
    connectFailure = ENOENT;
    assert(!card.Probe(getpid(), &retry) && retry == Card::Retry::OnChange);
    connectFailure = ENOMEM;
    assert(!card.Probe(getpid(), &retry) && retry == Card::Retry::Never);
    connectFailure = 0;
    assert(!card.Probe(static_cast<unsigned>(getpid()) + 1, &retry) && retry == Card::Retry::OnChange);
    assert(recv(pairfd[1], bytes, sizeof(bytes), MSG_DONTWAIT) < 0);
    assert(card.Probe(getpid(), &retry) && retry == Card::Retry::Never);
    assert(recv(pairfd[1], bytes, sizeof(bytes), MSG_DONTWAIT) == 1 && bytes[0] == 1);
    std::array<std::uint8_t, 16> rand{}, autn{};
    rand.fill(1);
    autn.fill(2);
    assert(!card.Authenticate({}, autn));
    using Bytes = std::vector<std::uint8_t>;
    Bytes sample{0, 0xdb, 8};
    sample.insert(sample.end(), 8, 0);
    for (int i = 0; i < 2; ++i) {
        sample.push_back(16);
        sample.insert(sample.end(), 16, 0);
    }
    sample.insert(sample.end(), {0x90, 0});
    assert(send(pairfd[1], sample.data(), sample.size(), 0) == static_cast<ssize_t>(sample.size()));
    assert(!card.Authenticate(rand, autn, static_cast<unsigned>(getpid()) + 1));
    assert(recv(pairfd[1], bytes, sizeof(bytes), MSG_DONTWAIT) < 0);
    auto answer = card.Authenticate(rand, autn, getpid());
    assert(answer && answer->res.size() == 8 && answer->ck.size() == 16 && answer->ik.size() == 16);
    assert(recv(pairfd[1], bytes, sizeof(bytes), MSG_DONTWAIT) == 33 && bytes[0] == 2);
    assert(!std::memcmp(bytes + 1, rand.data(), 16) && !std::memcmp(bytes + 17, autn.data(), 16));
    for (const auto& invalid : std::vector<Bytes>{{1}, {0, 0x90}, {0, 0xdc, 0x90, 0}, Bytes(300)}) {
        assert(send(pairfd[1], invalid.data(), invalid.size(), 0) == static_cast<ssize_t>(invalid.size()));
        assert(!card.Authenticate(rand, autn));
        assert(recv(pairfd[1], bytes, sizeof(bytes), MSG_DONTWAIT) == 33);
    }
    close(pairfd[1]);
    retry = Card::Retry::Listener;
    assert(!card.Probe(getpid(), &retry) && retry == Card::Retry::Never);
    close(pairfd[0]);
    std::puts("PASS MT6293 synthetic USIM exchange, peer credentials and malformed replies");
}
