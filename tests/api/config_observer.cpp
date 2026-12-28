// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "config_control.h"
#include "../platform/network_guard.hpp"
#include <atomic>
#include <cstddef>
#include <new>

namespace {
std::atomic<bool> observing{};
std::atomic<int> allocations{}, fail_at{}, exception_kind{};
std::atomic<int> wipes96{}, wipes32{}, wipe_failures{}, host_attempts{};
}
extern "C" void* __real__Znwm(std::size_t);
extern "C" void* __wrap__Znwm(std::size_t size) {
    if (observing) {
        const auto count = ++allocations;
        if (count == fail_at) {
            if (exception_kind == 1) throw std::bad_alloc{};
            throw 19;
        }
    }
    return __real__Znwm(size);
}
extern "C" void __real_wgc_private_sodium_memzero(void*, std::size_t);
extern "C" void __wrap_wgc_private_sodium_memzero(void* pointer, std::size_t size) noexcept {
    __real_wgc_private_sodium_memzero(pointer, size);
    const auto* bytes = static_cast<const unsigned char*>(pointer);
    unsigned char combined{};
    for (std::size_t i = 0; i < size; ++i) combined |= bytes[i];
    if (combined) ++wipe_failures;
    if (size == 96) ++wipes96;
    if (size == 32) ++wipes32;
}
extern "C" int __wrap_wgc_private_sodium_init() noexcept { ++host_attempts; return -1; }
extern "C" void __wrap_wgc_private_randombytes_stir() noexcept { ++host_attempts; }
extern "C" void __wrap_wgc_private_randombytes_buf(void*, std::size_t) noexcept { ++host_attempts; }
extern "C" int wgc_private_sodium_init();
extern "C" void config_observe_begin(int allocation, int kind) {
    allocations = 0; fail_at = allocation; exception_kind = kind;
    wipes96 = 0; wipes32 = 0; wipe_failures = 0; host_attempts = 0;
    observing = true;
}
extern "C" void config_observe_end() { observing = false; }
extern "C" int config_allocations() { return allocations.load(); }
extern "C" int config_wipes96() { return wipes96.load(); }
extern "C" int config_wipes32() { return wipes32.load(); }
extern "C" int config_wipe_failures() { return wipe_failures.load(); }
extern "C" int config_host_attempts() {
    return host_attempts + static_cast<int>(network_attempts());
}
extern "C" int config_host_control() {
    config_observe_begin(-1, 0);
    const auto result = wgc_private_sodium_init();
    config_observe_end();
    return result == -1 && config_host_attempts() == 1 ? 0 : 1;
}
