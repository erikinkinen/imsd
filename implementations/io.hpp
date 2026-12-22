// SPDX-License-Identifier: GPL-3.0-only
#pragma once

#include <unistd.h>

namespace imsd {

struct ScopedPath {
    const std::string& path;
    ~ScopedPath() { unlink(path.c_str()); }
};

struct Fd {
    int fd;
    explicit Fd(int value) : fd(value) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (fd >= 0) close(fd); }
};

} // namespace imsd
