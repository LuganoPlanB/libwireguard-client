// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/lwip_clock.hpp"
#include <cerrno>
#include <cstdint>
#include <time.h>
extern "C" int wgc_test_dependency_smoke(void);
extern "C" std::uint32_t sys_now() noexcept;
extern "C" int __real_clock_gettime(clockid_t, timespec*);
namespace { bool fail_clock{}; }
extern "C" int __wrap_clock_gettime(clockid_t id, timespec* out) {
    if (fail_clock) { errno = EIO; return -1; }
    return __real_clock_gettime(id, out);
}
int main() noexcept {
    using wgc::Status;
    if (sys_now() != 0 || wgc::lwip_clock_status() != Status::closed) return 10;
    fail_clock = true;
    if (wgc::lwip_clock_initialize() != Status::system_error) return 11;
    fail_clock = false;
    if (wgc::lwip_clock_initialize() != Status::ok ||
        wgc::lwip_clock_initialize() != Status::invalid_argument) return 12;
    const auto before = sys_now();
    fail_clock = true;
    if (sys_now() != before || wgc::lwip_clock_status() != Status::system_error) return 13;
    fail_clock = false;
    if (sys_now() != before || wgc::lwip_clock_status() != Status::system_error) return 14;
    wgc::lwip_clock_stop();
    wgc::lwip_clock_stop();
    if (wgc::lwip_clock_initialize() != Status::ok) return 15;
    const int result = wgc_test_dependency_smoke();
    if (wgc::lwip_clock_status() != Status::ok) return 16;
    wgc::lwip_clock_stop();
    return result;
}
