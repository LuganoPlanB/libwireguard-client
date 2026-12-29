// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PLATFORM_WINDOWS_NATIVE_HPP
#define WGC_PLATFORM_WINDOWS_NATIVE_HPP
#include "internal/runtime.hpp"
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <intrin.h>
#include <atomic>
#include <limits>

namespace wgc::platform::windows_detail {
class Handle {
public:
    explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() { reset(); }
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) { reset(); value_ = std::exchange(other.value_, nullptr); }
        return *this;
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const noexcept { return value_; }
    void reset() noexcept {
        if (value_) (void)::CloseHandle(std::exchange(value_, nullptr));
    }
private:
    HANDLE value_;
};
inline Status error(DWORD code) noexcept {
    switch (code) {
    case ERROR_INVALID_PARAMETER: return Status::invalid_argument;
    case ERROR_ACCESS_DENIED: return Status::denied;
    case ERROR_NOT_ENOUGH_MEMORY: case ERROR_OUTOFMEMORY:
    case ERROR_NO_SYSTEM_RESOURCES: case ERROR_TOO_MANY_OPEN_FILES:
        return Status::exhausted;
    default: return Status::system_error;
    }
}
// Floor the counter sample; round only the remaining wait duration upward.
// A 128-bit product keeps even synthetic large frequencies overflow-safe.
inline std::uint64_t counter_nanoseconds(std::uint64_t ticks, std::uint64_t frequency) noexcept {
    constexpr auto maximum = (std::numeric_limits<std::uint64_t>::max)();
    if (!frequency) return maximum;
    const auto seconds = ticks / frequency;
    if (seconds > maximum / 1000000000ULL) return maximum;
    unsigned __int64 high{}, remainder{};
    const auto low = ::_umul128(ticks % frequency, 1000000000ULL, &high);
    const auto fraction = ::_udiv128(high, low, frequency, &remainder);
    const auto whole = seconds * 1000000000ULL;
    return fraction > maximum - whole ? maximum : whole + fraction;
}
inline WallTime unix_time(std::uint64_t ticks) noexcept {
    constexpr std::uint64_t epoch = 116444736000000000ULL;
    constexpr std::uint64_t scale = 10000000ULL;
    if (ticks >= epoch) {
        const auto elapsed = ticks - epoch;
        return {static_cast<std::int64_t>(elapsed / scale),
                static_cast<std::uint32_t>((elapsed % scale) * 100ULL)};
    }
    const auto before = epoch - ticks;
    const auto fraction = before % scale;
    return {-static_cast<std::int64_t>(before / scale) - (fraction != 0 ? 1 : 0),
            fraction == 0 ? 0U : static_cast<std::uint32_t>((scale - fraction) * 100ULL)};
}
inline Status monotonic(Deadline& out) noexcept {
    out = {};
    LARGE_INTEGER frequency{}, counter{};
    if (!::QueryPerformanceFrequency(&frequency) || frequency.QuadPart <= 0)
        return Status::system_error;
    if (!::QueryPerformanceCounter(&counter) || counter.QuadPart < 0)
        return Status::system_error;
    out.nanoseconds = counter_nanoseconds(static_cast<std::uint64_t>(counter.QuadPart),
                                         static_cast<std::uint64_t>(frequency.QuadPart));
    return Status::ok;
}
inline DWORD wait_milliseconds(Deadline deadline, Deadline now) noexcept {
    if (now.nanoseconds >= deadline.nanoseconds) return 0;
    const auto remaining = deadline.nanoseconds - now.nanoseconds;
    const auto rounded = remaining / 1000000ULL + (remaining % 1000000ULL != 0);
    // INFINITE must never stand in for the largest finite deadline.
    constexpr DWORD maximum = INFINITE - 1;
    return rounded > maximum ? maximum : static_cast<DWORD>(rounded);
}
inline Status timeout(Deadline deadline, DWORD& milliseconds) noexcept {
    milliseconds = 0;
    Deadline now;
    const auto status = monotonic(now);
    if (status == Status::ok) milliseconds = wait_milliseconds(deadline, now);
    return status;
}
} // namespace wgc::platform::windows_detail

namespace wgc::platform {
// Shared by the Windows event and connected-UDP implementations only.
struct Cancellation::Impl {
    windows_detail::Handle wake;
    std::atomic<bool> requested{false};
};
}
#endif
