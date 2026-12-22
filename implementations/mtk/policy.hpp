// SPDX-License-Identifier: GPL-3.0-only
#pragma once

namespace imsd::mtk_soc {

// Optional local firewall gate. One connection authorizes exactly one
// connected UDP flow. Only imsd-media inherits it, so even a crash revokes
// permission when the broker sees EOF. No SIP identifiers cross the socket.
class RtpPolicy {
public:
    RtpPolicy() = default;
    RtpPolicy(const RtpPolicy&) = delete;
    RtpPolicy& operator=(const RtpPolicy&) = delete;
    ~RtpPolicy();
    int Fd() const { return fd_; }

    // Called after the daemon has validated both addresses, checked the
    // policy route and connected the socket, before any packets are sent.
    bool Request(const std::string& local, int sport, const std::string& peer, int dport,
                 const char* path = "/run/imsd/rtp-policy");
    bool Adopt(int fd);

    // No further commands are accepted. A closed or stalled broker must
    // end the leg without blocking audio delivery waiting for a reader.
    bool Alive() const;
    bool Report(std::string_view codec, std::uint64_t tx, std::uint64_t rx,
                std::uint64_t mic, std::uint64_t played) const;

private:
    static bool Trusted(int fd);
    bool Send(const std::string& packet) const;

    int fd_ = -1;
};

} // namespace imsd::mtk_soc
