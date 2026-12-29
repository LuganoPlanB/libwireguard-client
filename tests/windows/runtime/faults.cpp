// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "faults.hpp"
#undef QueryPerformanceFrequency
#undef QueryPerformanceCounter
#undef _beginthreadex
#undef WaitForSingleObject
#undef CreateEventW
#undef SetEvent
#undef WaitForMultipleObjects
#include <cerrno>
#include <new>
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    if (faults::allocation.exchange(false)) return nullptr;
    try { return ::operator new(size); } catch (...) { return nullptr; }
}
namespace faults {
BOOL WINAPI query_frequency(LARGE_INTEGER* out) noexcept {
    if (frequency.exchange(false)) return FALSE;
    return ::QueryPerformanceFrequency(out);
}
BOOL WINAPI query_counter(LARGE_INTEGER* out) noexcept {
    if (counter.exchange(false)) return FALSE;
    return ::QueryPerformanceCounter(out);
}
uintptr_t __cdecl begin_thread(void* attributes, unsigned stack, unsigned (__stdcall* entry)(void*),
                               void* context, unsigned flags, unsigned* id) noexcept {
    if (thread.exchange(false)) { errno = EAGAIN; return 0; }
    return ::_beginthreadex(attributes, stack, entry, context, flags, id);
}
DWORD WINAPI wait(HANDLE handle, DWORD duration) noexcept {
    const auto code = join_error.exchange(0);
    if (code) { ::SetLastError(code); return WAIT_FAILED; }
    return ::WaitForSingleObject(handle, duration);
}
HANDLE WINAPI create_event(LPSECURITY_ATTRIBUTES attributes, BOOL manual, BOOL initial, LPCWSTR name) noexcept {
    const auto code = event_error.exchange(0);
    if (code) { ::SetLastError(code); return nullptr; }
    return ::CreateEventW(attributes, manual, initial, name);
}
BOOL WINAPI set_event(HANDLE handle) noexcept {
    const auto code = signal_error.exchange(0);
    if (code) { ::SetLastError(code); return FALSE; }
    return ::SetEvent(handle);
}
DWORD WINAPI wait_multiple(DWORD count, const HANDLE* handles, BOOL all, DWORD duration) noexcept {
    auto* observed = observation.load();
    if (observed) {
        observed->inflight.fetch_add(1);
        observed->calls.fetch_add(1);
        (void)::SetEvent(observed->entered);
    }
    DWORD result{};
    const auto code = multi_error.exchange(0);
    if (code) { ::SetLastError(code); result = WAIT_FAILED; }
    else if (spurious.load() != 0) { spurious.fetch_sub(1); result = WAIT_OBJECT_0 + 1; }
    else result = ::WaitForMultipleObjects(count, handles, all, duration);
    const auto error = ::GetLastError();
    if (observed) {
        if (observed->hold_return) {
            (void)::SetEvent(observed->ready);
            if (::WaitForSingleObject(observed->release, 2000) != WAIT_OBJECT_0) {
                observed->gate_timeout = true;
                result = WAIT_FAILED;
            }
        }
        observed->inflight.fetch_sub(1);
    }
    ::SetLastError(error);
    return result;
}
}
