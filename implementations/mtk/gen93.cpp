// SPDX-License-Identifier: GPL-3.0-only

#include <fcntl.h>
#include <poll.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

import std;

#include "mtk/gen93.hpp"
#include "io.hpp"

namespace imsd::mtk_soc::gen93 {

static void Check(bool ok) {
    if (!ok) throw std::runtime_error("Gen93 transport unavailable");
}

bool HasActivation(const std::string& md1) {
    return std::filesystem::exists(md1 + "/ims_activate");
}

Fields ReadStatus(const std::string& md1, bool receiving) {
    std::ifstream input(md1 + "/ims");
    Fields fields;
    for (std::string value; input >> value;) {
        auto sep = value.find('=');
        Check(sep != std::string::npos && sep && sep + 1 < value.size());
        Check(fields.emplace(value.substr(0, sep), value.substr(sep + 1)).second);
    }
    Check(input.eof() && fields.at("online") == "1" && fields.at("usim") == "1");
    for (auto key : {"invalid", "malformed", "isim", "timed_out"})
        Check(fields.at(key) == "0");
    if (!receiving) Check(fields.at("partial") == "0" && fields.at("pdn") == "0");
    return fields;
}

void CheckReady(const Fields& f) {
    Check(f.at("protocol") == "compatible" && f.at("version") == "1" &&
          f.at("queued") == "0" && f.at("sent") == "1" && f.at("consumed") == "1");
}

static void Request(const std::string& path) {
    Fd file(open(path.c_str(), O_WRONLY | O_CLOEXEC | O_NOFOLLOW));
    Check(file.fd >= 0 && write(file.fd, "1\n", 2) == 2);
}

void Prepare(const std::string& md1, const std::function<bool()>& stopping,
             const std::function<void()>& checkCard) {
    auto wait = [&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
        Check(!stopping());
        return ReadStatus(md1);
    };
    auto f = ReadStatus(md1);
    if (f.at("protocol") == "idle") {
        Check(f.at("version") == "0" && f.at("sent") == "0" &&
              f.at("queued") == "0" && f.at("consumed") == "0" && !stopping());
        Request(md1 + "/ims_get_version");
        for (int i = 0; i < 25; ++i) {
            f = wait();
            if (f.at("protocol") != "queued" && f.at("protocol") != "pending") break;
        }
    }
    Check(f.at("protocol") == "compatible" && f.at("version") == "1");
    checkCard();
    f = ReadStatus(md1);
    Check(f.at("protocol") == "compatible" && f.at("version") == "1");
    if (f.at("sent") == "0") {
        Check(f.at("queued") == "0" && f.at("consumed") == "0" && !stopping());
        Request(md1 + "/ims_usim_ready");
        for (int i = 0; i < 15; ++i) {
            f = wait();
            if (f.at("consumed") == "1") break;
        }
    }
    CheckReady(f);
}

char Activate(const std::string& md1, int peer, const std::function<bool()>& done) {
    auto f = ReadStatus(md1);
    CheckReady(f);
    Check(f.at("activation") == "idle" && f.at("activation_result") == "none");
    for (auto key : {"confirmations", "aborts", "indications", "pdn_info",
                     "pdn_change", "pdn_response", "apn_lock"})
        Check(f.at(key) == "0");
    pollfd conn{peer, POLLIN | POLLRDHUP, 0};
    Check(!done() && poll(&conn, 1, 0) == 0);
    Request(md1 + "/ims_activate");
    // The driver bounds the complete exchange, including abort, at 25 s.
    auto end = std::chrono::steady_clock::now() + std::chrono::seconds(26);
    while (std::chrono::steady_clock::now() < end) {
        Check(poll(&conn, 1, 100) == 0 && !done());
        f = ReadStatus(md1, true);
        Check(f.at("protocol") == "compatible" && f.at("version") == "1");
        auto& state = f.at("activation");
        if (state == "pending" || state == "queued" || state == "aborting") continue;
        Check(state == "reply" && f.at("partial") == "0" &&
              f.at("confirmations") == "1" && f.at("aborts") == "0");
        auto& result = f.at("activation_result");
        if (result == "context") return 'C';
        if (result == "deferred") return 'D';
        if (result == "reject" || result == "reject29" || result == "reject33") return 'R';
        break;
    }
    throw std::runtime_error("Gen93 activation failed");
}

// ModemManager may satisfy Connect without a Gen93 request. Otherwise it
// asks once through this socket while our synchronous D-Bus call is pending.
void Connect(const std::string& md1, const std::string& path, const std::string& bearer,
             pid_t pid, const std::function<bool()>& stopping, const std::function<bool()>& ownsName,
             const std::function<void()>& connect) {
    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    Check(path.size() < sizeof(addr.sun_path) && pid > 0 && bearer.size() <= 128);
    std::memcpy(addr.sun_path, path.c_str(), path.size() + 1);
    Fd server(socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0));
    Check(server.fd >= 0 && bind(server.fd, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0);
    ScopedPath cleanup{path};
    Check(chmod(path.c_str(), 0600) == 0 && listen(server.fd, 1) == 0);
    bool accepted = false;
    std::jthread handler([&](std::stop_token token) {
        auto done = [&] { return token.stop_requested() || stopping(); };
        try {
            pollfd listener{server.fd, POLLIN, 0};
            int ready = 0;
            while (!done() && !(ready = poll(&listener, 1, 100))) {}
            if (ready == 0) { accepted = true; return; }
            Check(ready == 1 && listener.revents == POLLIN);
            Fd client(accept4(server.fd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK));
            ucred peer{};
            socklen_t len = sizeof(peer);
            Check(client.fd >= 0 && getsockopt(client.fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) == 0 &&
                  len == sizeof(peer) && peer.uid == geteuid() && peer.pid == pid);
            pollfd in{client.fd, POLLIN, 0};
            char buf[128];
            Check(poll(&in, 1, 1000) == 1 && in.revents == POLLIN &&
                  recv(client.fd, buf, sizeof(buf), MSG_TRUNC) == static_cast<ssize_t>(bearer.size()) &&
                  std::memcmp(buf, bearer.data(), bearer.size()) == 0);
            char result = 'F';
            auto nextCheck = std::chrono::steady_clock::now();
            auto cancelled = [&] {
                if (done()) return true;
                if (std::chrono::steady_clock::now() >= nextCheck) {
                    if (!ownsName()) return true;
                    nextCheck = std::chrono::steady_clock::now() + std::chrono::seconds(1);
                }
                return done();
            };
            try { result = Activate(md1, client.fd, cancelled); }
            catch (...) { /* The modem plugin needs a definite failure reply. */ }
            Check(send(client.fd, &result, 1, MSG_NOSIGNAL) == 1);
            accepted = result == 'C' || result == 'D';
        } catch (...) { accepted = false; }
    });
    connect();
    handler.request_stop();
    handler.join();
    Check(accepted && !stopping());
}

} // namespace imsd::mtk_soc::gen93
