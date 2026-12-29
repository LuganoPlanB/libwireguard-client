// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_WINDOWS_RUNTIME_FAULTS_HPP
#define WGC_WINDOWS_RUNTIME_FAULTS_HPP
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <process.h>
#include <atomic>
namespace faults {
inline std::atomic<bool> allocation{false}, frequency{false}, counter{false}, thread{false};
inline std::atomic<DWORD> join_error{0};
inline std::atomic<DWORD> event_error{0}, signal_error{0}, multi_error{0};
inline std::atomic<unsigned> spurious{0};
struct WaitObservation {
    HANDLE entered{}, ready{}, release{}; // Borrowed from the owning fixture.
    bool hold_return{};
    std::atomic<unsigned> calls{0}, inflight{0};
    std::atomic<bool> gate_timeout{false};
};
inline std::atomic<WaitObservation*> observation{nullptr};
BOOL WINAPI query_frequency(LARGE_INTEGER*) noexcept;
BOOL WINAPI query_counter(LARGE_INTEGER*) noexcept;
uintptr_t __cdecl begin_thread(void*, unsigned, unsigned (__stdcall*)(void*), void*, unsigned, unsigned*) noexcept;
DWORD WINAPI wait(HANDLE, DWORD) noexcept;
HANDLE WINAPI create_event(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR) noexcept;
BOOL WINAPI set_event(HANDLE) noexcept;
DWORD WINAPI wait_multiple(DWORD, const HANDLE*, BOOL, DWORD) noexcept;
}
// Forced into only the fault-test runtime object; never the normal backend.
#ifdef WGC_RUNTIME_INJECT
#define QueryPerformanceFrequency faults::query_frequency
#define QueryPerformanceCounter faults::query_counter
#define _beginthreadex faults::begin_thread
#define WaitForSingleObject faults::wait
#define CreateEventW faults::create_event
#define SetEvent faults::set_event
#define WaitForMultipleObjects faults::wait_multiple
#endif
#endif
