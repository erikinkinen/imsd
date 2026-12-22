// SPDX-License-Identifier: GPL-3.0-only
#pragma once

namespace imsd {

// A call may have its own PipeWire graph, independent of the desktop's
// defaults. A missing call target must never send speech to another device.
struct PipeWireTargets {
    std::string source, sink, remote;

    static PipeWireTargets Environment() {
        auto value = [](const char* name) {
            const char* text = std::getenv(name);
            return std::string(text ? text : "");
        };
        return {value("IMSD_AUDIO_SOURCE"), value("IMSD_AUDIO_SINK"), value("IMSD_AUDIO_REMOTE")};
    }

    bool Valid() const {
        auto name = [](std::string_view text) {
            constexpr std::string_view chars = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ._-";
            return text.empty() || (text.size() <= 127 && !text.starts_with('.') && !text.starts_with('_') &&
                                   !text.starts_with('-') && text.find_first_not_of(chars) == std::string_view::npos);
        };
        return name(source) && name(sink) && name(remote) && source != "0" && sink != "0";
    }

    void Append(std::vector<std::string>& argv, bool play) const {
        if (!remote.empty()) argv.insert(argv.end(), {"--remote", remote});
        const auto& target = play ? sink : source;
        if (!target.empty()) {
            argv.insert(argv.end(), {"--properties", "node.dont-fallback=true node.dont-reconnect=true node.dont-move=true",
                                     "--target", target});
        }
    }
};

} // namespace imsd
