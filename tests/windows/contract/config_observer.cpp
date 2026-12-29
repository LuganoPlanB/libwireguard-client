// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "../../api/config_control.h"
#include "../../platform/network_guard.hpp"
#include <atomic>
#include <cstddef>
#include <cstdlib>
#include <new>

namespace {
std::atomic<bool> observing{};
std::atomic<int> allocations{}, fail_at{}, exception_kind{}, wipes96{}, wipes32{}, wipe_failures{}, entropy{};
}
void* operator new(std::size_t size) {
    if (observing && ++allocations == fail_at) {
        if (exception_kind == 1) throw std::bad_alloc{};
        throw 19;
    }
    if (void* pointer = std::malloc(size ? size : 1)) return pointer;
    throw std::bad_alloc{};
}
void operator delete(void* pointer) noexcept { std::free(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
extern "C" void wgc_private_sodium_memzero(void*, std::size_t);
extern "C" void contract_sodium_memzero(void* pointer, std::size_t size) noexcept {
    wgc_private_sodium_memzero(pointer, size);
    const auto* bytes = static_cast<const unsigned char*>(pointer);
    unsigned char combined{};
    for (std::size_t i = 0; i < size; ++i) combined |= bytes[i];
    if (combined) ++wipe_failures;
    if (size == 96) ++wipes96;
    if (size == 32) ++wipes32;
}
extern "C" int contract_sodium_init() noexcept { ++entropy; return -1; }
extern "C" void contract_randombytes_stir() noexcept { ++entropy; }
extern "C" void contract_randombytes_buf(void*, std::size_t) noexcept { ++entropy; }
extern "C" void contract_network_reset() noexcept;
extern "C" int contract_network_positive() noexcept;
extern "C" void config_observe_begin(int allocation, int kind) {
    allocations = 0; fail_at = allocation; exception_kind = kind;
    wipes96 = 0; wipes32 = 0; wipe_failures = 0; entropy = 0;
    contract_network_reset(); observing = true;
}
extern "C" void config_observe_end() { observing = false; }
extern "C" int config_allocations() { return allocations.load(); }
extern "C" int config_wipes96() { return wipes96.load(); }
extern "C" int config_wipes32() { return wipes32.load(); }
extern "C" int config_wipe_failures() { return wipe_failures.load(); }
extern "C" int config_host_attempts() { return entropy + static_cast<int>(network_attempts()); }
extern "C" int config_host_control() { return contract_network_positive(); }
