// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Compile the exact native implementation in an isolated test consumer.
// Only OS call boundaries are observed/injected; native synchronization,
// cancellation and thread ownership still execute their production code.
#include "../../../src/platform/windows/native.hpp"
#include <atomic>
#include <cerrno>
#include <exception>
#include <new>
#include <process.h>
extern "C" void contract_native_lock_before() noexcept;
extern "C" void contract_native_lock_after() noexcept;
extern "C" int contract_native_wait() noexcept;
extern "C" int contract_native_clock(std::uint64_t*) noexcept;
static void WINAPI contract_native_acquire(PSRWLOCK mutex) noexcept {
    contract_native_lock_before(); ::AcquireSRWLockExclusive(mutex); contract_native_lock_after();
}
static BOOLEAN WINAPI contract_native_try(PSRWLOCK mutex) noexcept {
    contract_native_lock_before();
    const auto acquired = ::TryAcquireSRWLockExclusive(mutex);
    if (acquired) contract_native_lock_after();
    return acquired;
}
static DWORD WINAPI contract_native_multiple(DWORD count, const HANDLE* handles, BOOL all, DWORD milliseconds) noexcept {
    if (contract_native_wait()) { SetLastError(ERROR_INVALID_PARAMETER); return WAIT_FAILED; }
    return ::WaitForMultipleObjects(count, handles, all, milliseconds);
}
namespace wgc::platform::windows_detail {
static Status contract_native_monotonic(Deadline& out) noexcept {
    std::uint64_t value{};
    const auto injected = contract_native_clock(&value);
    if (injected < 0) { out = {}; return Status::system_error; }
    if (injected) { out = {value}; return Status::ok; }
    return monotonic(out);
}
static Status contract_native_timeout(Deadline deadline, DWORD& milliseconds) noexcept {
    milliseconds = 0; Deadline sample;
    const auto result = contract_native_monotonic(sample);
    if (result == Status::ok) milliseconds = wait_milliseconds(deadline, sample);
    return result;
}
}
#define AcquireSRWLockExclusive contract_native_acquire
#define TryAcquireSRWLockExclusive contract_native_try
#define WaitForMultipleObjects contract_native_multiple
#define monotonic contract_native_monotonic
#define timeout contract_native_timeout
#include "../../../src/platform/windows/runtime.cpp"
