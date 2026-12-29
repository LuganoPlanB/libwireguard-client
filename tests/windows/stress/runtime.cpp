// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// The explicit object replaces only the archive's runtime member in this test.
// Every wait still executes the unchanged native implementation and real OS API.
#include "platform/windows/native.hpp"
#include <atomic>
#include <process.h>
extern thread_local unsigned stress_wait_bit;
extern std::atomic<unsigned> stress_waits;
static DWORD WINAPI stress_multiple(DWORD count, const HANDLE* handles, BOOL all, DWORD milliseconds) noexcept {
    if (stress_wait_bit && milliseconds) stress_waits.fetch_or(stress_wait_bit);
    return ::WaitForMultipleObjects(count, handles, all, milliseconds);
}
#define WaitForMultipleObjects stress_multiple
#include "../../../src/platform/windows/runtime.cpp"
