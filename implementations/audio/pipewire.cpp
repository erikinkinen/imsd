// SPDX-License-Identifier: GPL-3.0-only
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include <pipewire/pipewire.h>
#include <spa/param/audio/format-utils.h>

import std;

#include "audio/pipewire.hpp"
#include "pipewire-targets.hpp"

namespace imsd {
namespace {

using Sample = std::int16_t;
using Stamp = std::int64_t;

Stamp Timestamp(std::chrono::steady_clock::time_point time = std::chrono::steady_clock::now()) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count();
}

// Local SOCK_SEQPACKET messages carry at most one 20 ms wideband frame.
// The header alone marks a broken route. Never block RTP on graph scheduling.
struct Packet {
    Stamp stamp;
    Sample samples[320];
};

bool Send(int fd, std::span<const Sample> pcm, Stamp now) {
    Packet p;
    p.stamp = now;
    do {
        auto part = pcm.first(std::min(pcm.size(), std::size(p.samples)));
        if (!part.empty()) std::ranges::copy(part, p.samples);
        auto size = sizeof(p.stamp) + part.size_bytes();
        if (send(fd, &p, size, MSG_DONTWAIT | MSG_NOSIGNAL) != static_cast<ssize_t>(size))
            return false;
        pcm = pcm.subspan(part.size());
    } while (!pcm.empty());
    return true;
}

// A graph quantum need not divide a codec frame. Keep the unconsumed tail,
// discarding old speech on route changes or if either endpoint stalls.
class Samples {
    struct Part {
        Packet packet;
        std::size_t offset, count;
    };
    std::deque<Part> queue_;
    std::size_t pending_ = 0;
    Stamp since_ = 0;

public:
    void Reset(Stamp now) {
        queue_.clear();
        pending_ = 0;
        since_ = now;
    }

    bool Read(int fd, std::span<Sample> out, bool capture, Stamp now) {
        std::ranges::fill(out, 0);
        const auto oldest = std::max(since_, now - (capture ? 60'000'000 : 120'000'000));
        for (int i = 0; i < 32; ++i) {
            Part part{};
            auto n = recv(fd, &part.packet, sizeof(Packet), MSG_DONTWAIT | MSG_TRUNC);
            if (n <= 0) {
                if (!n) Reset(now);
                break;
            }
            if (n == sizeof(Stamp)) {
                Reset(0);
                continue;
            }
            if (n < static_cast<ssize_t>(sizeof(Stamp)) || n > static_cast<ssize_t>(sizeof(Packet)) ||
                n % sizeof(Sample) || part.packet.stamp < oldest || part.packet.stamp > now + 20'000'000)
                continue;
            part.count = (static_cast<std::size_t>(n) - sizeof(Stamp)) / sizeof(Sample);
            pending_ += part.count;
            queue_.push_back(part);
        }
        while (!queue_.empty() && (queue_.front().packet.stamp < oldest || pending_ > 320 * 6)) {
            pending_ -= queue_.front().count;
            queue_.pop_front();
        }
        if (!pending_ || (capture && pending_ < out.size())) return false;
        while (!out.empty() && !queue_.empty()) {
            auto& part = queue_.front();
            auto count = std::min(out.size(), part.count);
            std::copy_n(part.packet.samples + part.offset, count, out.data());
            part.offset += count;
            part.count -= count;
            pending_ -= count;
            if (!part.count) queue_.pop_front();
            out = out.subspan(count);
        }
        return true;
    }
};

pw_properties* Properties(bool play, const char* group, const std::string& target) {
    auto* props = pw_properties_new(
        PW_KEY_MEDIA_TYPE, "Audio",
        PW_KEY_MEDIA_CATEGORY, play ? "Playback" : "Capture",
        PW_KEY_MEDIA_CLASS, play ? "Stream/Output/Audio" : "Stream/Input/Audio",
        PW_KEY_MEDIA_ROLE, "Communication",
        PW_KEY_NODE_GROUP, group,
        PW_KEY_NODE_AUTOCONNECT, target.empty() ? "false" : "true",
        "node.dont-fallback", "true",
        PW_KEY_STREAM_DONT_REMIX, "true",
        PW_KEY_AUDIO_CHANNELS, "1",
        "audio.position", "[ MONO ]",
        PW_KEY_NODE_LATENCY, "1/50", nullptr);
    if (props && !target.empty() &&
        (pw_properties_set(props, PW_KEY_TARGET_OBJECT, target.c_str()) < 0 ||
         pw_properties_set(props, PW_KEY_NODE_DONT_RECONNECT, "true") < 0 ||
         pw_properties_set(props, "node.dont-move", "true") < 0)) {
        pw_properties_free(props);
        return nullptr;
    }
    return props;
}

// All events, including process, run on the PipeWire main loop. The two
// streams share a client and a group so the session manager can pair them.
struct Stream {
    int fd;
    bool play;
    bool failed = false;
    bool running = false;
    pw_stream* stream = nullptr;
    pw_stream_events events{};
    spa_hook listener{};
    Samples samples;

    Stream(int socket, bool playback) : fd(socket), play(playback) {}
    ~Stream() {
        if (stream) {
            spa_hook_remove(&listener);
            pw_stream_destroy(stream);
        }
    }

    bool Connect(pw_core* core, int rate, const char* group, const std::string& target) {
        auto* props = Properties(play, group, target);
        if (!props) return false;
        stream = pw_stream_new(core, play ? "Call playback" : "Call capture", props);
        if (!stream) return false;
        events.version = PW_VERSION_STREAM_EVENTS;
        events.state_changed = [](void* data, pw_stream_state old, pw_stream_state state, const char*) {
            auto& self = *static_cast<Stream*>(data);
            self.running = state == PW_STREAM_STATE_STREAMING;
            self.samples.Reset(Timestamp());
            if (!self.play) Send(self.fd, {}, Timestamp());
            if (state == PW_STREAM_STATE_PAUSED && old == PW_STREAM_STATE_STREAMING)
                pw_stream_flush(self.stream, false);
            if (state == PW_STREAM_STATE_ERROR || state == PW_STREAM_STATE_UNCONNECTED)
                self.failed = true;
        };
        events.process = [](void* data) { static_cast<Stream*>(data)->Process(); };
        pw_stream_add_listener(stream, &listener, &events, this);
        std::uint8_t pod[512];
        spa_pod_builder builder = SPA_POD_BUILDER_INIT(pod, sizeof(pod));
        spa_audio_info_raw info{};
        info.format = SPA_AUDIO_FORMAT_S16;
        info.rate = static_cast<std::uint32_t>(rate);
        info.channels = 1;
        info.position[0] = SPA_AUDIO_CHANNEL_MONO;
        const spa_pod* format = spa_format_audio_raw_build(&builder, SPA_PARAM_EnumFormat, &info);
        auto flags = static_cast<pw_stream_flags>(PW_STREAM_FLAG_MAP_BUFFERS |
                     (target.empty() ? 0 : PW_STREAM_FLAG_AUTOCONNECT | PW_STREAM_FLAG_DONT_RECONNECT));
        return format && pw_stream_connect(stream, play ? PW_DIRECTION_OUTPUT : PW_DIRECTION_INPUT,
                                           PW_ID_ANY, flags, &format, 1) >= 0;
    }

    void Process() {
        auto* b = pw_stream_dequeue_buffer(stream);
        if (!b) return;
        auto* d = b->buffer->n_datas ? b->buffer->datas : nullptr;
        if (d && d->data && d->chunk) {
            auto* chunk = d->chunk;
            auto* pcm = static_cast<Sample*>(d->data);
            if (play) {
                std::size_t n = d->maxsize / sizeof(Sample);
                if (b->requested) n = std::min<std::size_t>(n, b->requested);
                if (running) samples.Read(fd, {pcm, n}, false, Timestamp());
                else std::fill_n(pcm, n, 0);
                chunk->offset = 0;
                chunk->stride = sizeof(Sample);
                chunk->size = n * sizeof(Sample);
                chunk->flags = 0;
                b->size = n;
            } else if (running && chunk->size && !(chunk->flags & (SPA_CHUNK_FLAG_CORRUPTED | SPA_CHUNK_FLAG_EMPTY)) &&
                       !(chunk->offset % sizeof(Sample)) && !(chunk->size % sizeof(Sample)) &&
                       chunk->offset <= d->maxsize && chunk->size <= d->maxsize - chunk->offset) {
                Send(fd, {pcm + chunk->offset / sizeof(Sample), chunk->size / sizeof(Sample)}, Timestamp());
            }
        }
        pw_stream_queue_buffer(stream, b);
    }
};

bool Disconnected(int fd, int timeout) {
    pollfd peer{fd, 0, 0};
    int rc = poll(&peer, 1, timeout);
    return rc > 0 || (rc < 0 && errno != EINTR);
}

void RunGraph(int fd, const PipeWireTargets& targets, int rate, bool capture, bool playback,
              const std::string& group) {
    auto* loop = pw_loop_new(nullptr);
    if (!loop) return;
    pw_loop_enter(loop);
    auto* context = pw_context_new(loop, nullptr, 0);
    if (context) {
        auto* props = targets.remote.empty() ? nullptr :
                      pw_properties_new(PW_KEY_REMOTE_NAME, targets.remote.c_str(), nullptr);
        auto* core = pw_context_connect(context, props, 0);
        if (core) {
            bool lost = false;
            spa_hook listener{};
            pw_core_events events{};
            events.version = PW_VERSION_CORE_EVENTS;
            events.error = [](void* data, std::uint32_t id, int, int res, const char*) {
                if (id == PW_ID_CORE || res == -EPIPE) *static_cast<bool*>(data) = true;
            };
            pw_core_add_listener(core, &listener, &events, &lost);
            {
                Stream input(fd, false), output(fd, true);
                if ((!capture || input.Connect(core, rate, group.c_str(), targets.source)) &&
                    (!playback || output.Connect(core, rate, group.c_str(), targets.sink))) {
                    while (!lost && !input.failed && !output.failed && !Disconnected(fd, 0)) {
                        int rc = pw_loop_iterate(loop, 50);
                        if (rc < 0 && rc != -EINTR) break;
                    }
                }
            }
            spa_hook_remove(&listener);
            pw_core_disconnect(core);
        }
        pw_context_destroy(context);
    }
    pw_loop_leave(loop);
    pw_loop_destroy(loop);
}

// The desktop user may supply arbitrary PipeWire configuration. Hand the
// audio process only PCM. The RTP socket, policy lease and control pipe
// remain in the media worker.
bool AudioUser(int fd, pid_t parent, const passwd* user) {
    if (fd != 3 && dup2(fd, 3) < 0) return false;
    if (syscall(SYS_close_range, 4u, UINT_MAX, 0u)) return false;
    int null = open("/dev/null", O_RDWR);
    if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDOUT_FILENO) < 0) return false;
    if (null > STDERR_FILENO) close(null);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return false;
    if (user) {
        auto dir = std::format("/run/user/{}", user->pw_uid);
        if (setgroups(0, nullptr) || setgid(user->pw_gid) || setuid(user->pw_uid) ||
            clearenv() || setenv("XDG_RUNTIME_DIR", dir.c_str(), 1) ||
            setenv("HOME", user->pw_dir, 1) || setenv("USER", user->pw_name, 1)) return false;
    }
    return geteuid() && !prctl(PR_SET_PDEATHSIG, SIGKILL) && getppid() == parent;
}

} // namespace

struct CallAudio::State {
    int fd = -1;
    pid_t pid = -1;
    Samples input;
};

CallAudio::CallAudio() : state_(std::make_unique<State>()) {}

CallAudio::~CallAudio() {
    if (state_->fd >= 0) close(state_->fd);
    if (state_->pid <= 0) return;
    for (int i = 0; i < 20; ++i) {
        auto done = waitpid(state_->pid, nullptr, WNOHANG);
        if (done == state_->pid || (done < 0 && errno == ECHILD)) return;
        usleep(10000);
    }
    kill(state_->pid, SIGKILL);
    while (waitpid(state_->pid, nullptr, 0) < 0 && errno == EINTR) {}
}

bool CallAudio::Start(const PipeWireTargets& targets, int rate, bool capture, bool playback) {
    if (!targets.Valid() || state_->fd >= 0 || (!capture && !playback)) return false;
    passwd account{};
    passwd* user = nullptr;
    char buf[4096];
    if (!geteuid()) {
        auto* name = std::getenv("AUDIO_USER");
        if (getpwnam_r(name ? name : "user", &account, buf, sizeof(buf), &user) ||
            !user || !user->pw_uid) return false;
    }
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair)) return false;
    const auto parent = getpid();
    state_->pid = fork();
    if (!state_->pid) {
        if (!AudioUser(pair[1], parent, user)) _exit(1);
        pw_init(nullptr, nullptr);
        auto group = std::format("call-{}-{}", getpid(), Timestamp());
        do {
            RunGraph(3, targets, rate, capture, playback, group);
            if (capture) Send(3, {}, Timestamp());
        } while (!Disconnected(3, 250));
        pw_deinit();
        _exit(0);
    }
    close(pair[1]);
    if (state_->pid < 0) {
        close(pair[0]);
        return false;
    }
    state_->fd = pair[0];
    return true;
}

bool CallAudio::Capture(std::span<Sample> pcm) {
    return state_->input.Read(state_->fd, pcm, true, Timestamp());
}

bool CallAudio::Play(std::span<const Sample> pcm, std::chrono::steady_clock::time_point received) {
    return Send(state_->fd, pcm, Timestamp(received));
}

bool CallAudio::SelfTest() {
    for (bool play : {false, true}) {
        for (bool pinned : {false, true}) {
            std::string target = pinned ? "test.node" : "";
            auto* p = Properties(play, "test.group", target);
            if (!p) return false;
            auto has = [p](const char* key, std::string_view expected) {
                auto* actual = pw_properties_get(p, key);
                return actual && expected == actual;
            };
            bool valid = has(PW_KEY_MEDIA_CLASS, play ? "Stream/Output/Audio" : "Stream/Input/Audio") &&
                         has(PW_KEY_MEDIA_ROLE, "Communication") && has(PW_KEY_NODE_GROUP, "test.group") &&
                         has(PW_KEY_AUDIO_CHANNELS, "1") && has("audio.position", "[ MONO ]") &&
                         has(PW_KEY_NODE_AUTOCONNECT, pinned ? "true" : "false") &&
                         has("node.dont-fallback", "true") && has(PW_KEY_STREAM_DONT_REMIX, "true") &&
                         (pinned ? has(PW_KEY_TARGET_OBJECT, target) && has("node.dont-move", "true") &&
                                   has(PW_KEY_NODE_DONT_RECONNECT, "true") : !pw_properties_get(p, PW_KEY_TARGET_OBJECT));
            pw_properties_free(p);
            if (!valid) return false;
        }
    }

    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair)) return false;
    Samples queue;
    std::array<Sample, 4> out{};
    const std::array<Sample, 2> first{1, 2}, second{3, 4};
    const std::array<Sample, 4> whole{1, 2, 3, 4}, zero{};
    bool ok = Send(pair[0], first, 1) && !queue.Read(pair[1], out, true, 2) && out == zero &&
              Send(pair[0], second, 3) && queue.Read(pair[1], out, true, 4) && out == whole &&
              Send(pair[0], whole, 5) && Send(pair[0], {}, 6) &&
              !queue.Read(pair[1], out, true, 7) && out == zero;
    queue.Reset(20);
    ok = ok && Send(pair[0], whole, 10) && !queue.Read(pair[1], out, false, 21) && out == zero &&
         Send(pair[0], whole, 22) && queue.Read(pair[1], out, false, 23) && out == whole &&
         Send(pair[0], whole, 24) && !queue.Read(pair[1], out, true, 90'000'000) && out == zero;
    close(pair[0]);
    ok = ok && Disconnected(pair[1], 0) && !queue.Read(pair[1], out, true, 100'000'000) && out == zero;
    close(pair[1]);
    return ok;
}

} // namespace imsd
