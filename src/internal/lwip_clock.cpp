// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "lwip_clock.hpp"
#include "runtime.hpp"

namespace {
wgc::platform::Clock clock_owner;
wgc::Status clock_status = wgc::Status::closed;
std::uint32_t last_milliseconds{};
bool initialized{};
}

namespace wgc {
Status lwip_clock_initialize() noexcept {
    if (initialized) return Status::invalid_argument;
    const auto status = clock_owner.initialize();
    if (status != Status::ok) return status;
    Deadline now;
    clock_status = clock_owner.now(now);
    if (clock_status != Status::ok) {
        clock_owner = platform::Clock{};
        return clock_status;
    }
    last_milliseconds = static_cast<std::uint32_t>(now.nanoseconds / 1000000);
    initialized = true;
    return Status::ok;
}
void lwip_clock_stop() noexcept {
    clock_owner = platform::Clock{};
    clock_status = Status::closed;
    last_milliseconds = 0;
    initialized = false;
}
Status lwip_clock_status() noexcept { return clock_status; }
}

extern "C" std::uint32_t sys_now() noexcept {
    if (clock_status != wgc::Status::ok) return last_milliseconds;
    wgc::Deadline now;
    clock_status = clock_owner.now(now);
    if (clock_status == wgc::Status::ok)
        last_milliseconds = static_cast<std::uint32_t>(now.nanoseconds / 1000000);
    return last_milliseconds;
}

// Private C bridge for vendor integration and archive-only C consumers. These
// names are reserved to the bundle and are not an installed/public API.
extern "C" int wgc_private_clock_initialize() noexcept {
    return wgc::lwip_clock_initialize() == wgc::Status::ok ? 0 : -1;
}
extern "C" int wgc_private_clock_status() noexcept {
    return wgc::lwip_clock_status() == wgc::Status::ok ? 0 : -1;
}
extern "C" void wgc_private_clock_stop() noexcept { wgc::lwip_clock_stop(); }
