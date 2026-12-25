// SPDX-License-Identifier: GPL-3.0-only
#pragma once

namespace imsd {

struct PipeWireTargets;

// Each leg has one writer and one reader. Neither waits for a graph link.
class CallAudio {
public:
    CallAudio();
    ~CallAudio();
    bool Start(const PipeWireTargets& targets, int rate, bool capture, bool playback);
    bool Capture(std::span<std::int16_t> pcm);
    bool Play(std::span<const std::int16_t> pcm, std::chrono::steady_clock::time_point received);
    static bool SelfTest();

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace imsd
