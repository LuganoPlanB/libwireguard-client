// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <windows.h>
#include <atomic>
#include <cstdlib>
extern "C" void boundary_native_wait_entered() noexcept;
namespace {
std::atomic<DWORD> waiter_thread{};
decltype(&::WaitForMultipleObjects) original_wait = &::WaitForMultipleObjects;
DWORD WINAPI observed_wait(DWORD count, const HANDLE* handles, BOOL all, DWORD milliseconds) {
    if (GetCurrentThreadId() == waiter_thread.load()) boundary_native_wait_entered();
    return original_wait(count, handles, all, milliseconds);
}
struct Install {
    Install() {
        auto* base = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        auto* imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        unsigned patched{};
        for (; imports->Name; ++imports) {
            auto* slot = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imports->FirstThunk);
            for (; slot->u1.Function; ++slot) if (slot->u1.Function == reinterpret_cast<ULONG_PTR>(original_wait)) {
                DWORD previous{}, ignored{};
                if (!VirtualProtect(&slot->u1.Function, sizeof(slot->u1.Function), PAGE_READWRITE, &previous)) std::abort();
                slot->u1.Function = reinterpret_cast<ULONG_PTR>(&observed_wait);
                if (!VirtualProtect(&slot->u1.Function, sizeof(slot->u1.Function), previous, &ignored)) std::abort();
                ++patched;
            }
        }
        if (!patched) std::abort();
    }
} install;
}
extern "C" void boundary_native_waiter_thread() noexcept { waiter_thread = GetCurrentThreadId(); }
