// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PLATFORM_LINUX_NATIVE_HPP
#define WGC_PLATFORM_LINUX_NATIVE_HPP
#include "internal/runtime.hpp"
#include <atomic>
#include <cerrno>
#include <climits>
#include <poll.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>

namespace wgc::platform::linux_detail {
class Descriptor {
public:
    explicit Descriptor(int value = -1) noexcept : value_(value) {}
    ~Descriptor() { reset(); }
    Descriptor(Descriptor&& other) noexcept : value_(std::exchange(other.value_, -1)) {}
    Descriptor& operator=(Descriptor&& other) noexcept {
        if (this != &other) { reset(); value_ = std::exchange(other.value_, -1); }
        return *this;
    }
    Descriptor(const Descriptor&) = delete;
    Descriptor& operator=(const Descriptor&) = delete;
    int get() const noexcept { return value_; }
    void reset() noexcept {
        // Linux releases the descriptor even when close reports EINTR. Retrying
        // could close an unrelated descriptor reused by another thread.
        if (value_ >= 0) { const int owned = std::exchange(value_, -1); (void)::close(owned); }
    }
private:
    int value_;
};
inline Status error(int value) noexcept {
    switch (value) {
    case EINVAL: case EDEADLK: return Status::invalid_argument;
    case EACCES: case EPERM: return Status::denied;
    case ENOMEM: case ENOBUFS: case EMFILE: case ENFILE: case EAGAIN: return Status::exhausted;
    default: return Status::system_error;
    }
}
inline Status monotonic(Deadline& out) noexcept {
    out = {};
    timespec time{};
    if (::clock_gettime(CLOCK_MONOTONIC, &time) != 0) return error(errno);
    out.nanoseconds = static_cast<std::uint64_t>(time.tv_sec) * 1000000000ULL +
                      static_cast<std::uint64_t>(time.tv_nsec);
    return Status::ok;
}
inline Status notify(int descriptor) noexcept {
    const std::uint64_t one = 1;
    for (;;) {
        if (::write(descriptor, &one, sizeof(one)) == sizeof(one)) return Status::ok;
        if (errno == EINTR) continue;
        // A saturated eventfd is already readable, so the wake is retained.
        if (errno == EAGAIN) return Status::ok;
        return error(errno);
    }
}
// Recompute an upward-rounded bounded poll interval from the original deadline.
inline Status timeout(Deadline deadline, int& milliseconds) noexcept {
    Deadline now;
    const auto status = monotonic(now);
    if (status != Status::ok) return status;
    if (now.nanoseconds >= deadline.nanoseconds) { milliseconds = 0; return Status::ok; }
    const auto remaining = deadline.nanoseconds - now.nanoseconds;
    const auto rounded = remaining / 1000000ULL + (remaining % 1000000ULL != 0);
    milliseconds = rounded > INT_MAX ? INT_MAX : static_cast<int>(rounded);
    return Status::ok;
}
} // namespace wgc::platform::linux_detail

namespace wgc::platform {
// Shared only by Linux event and future UDP translation units. Never exported.
struct Cancellation::Impl {
    linux_detail::Descriptor wake;
    std::atomic<bool> requested{false};
};
}
#endif
