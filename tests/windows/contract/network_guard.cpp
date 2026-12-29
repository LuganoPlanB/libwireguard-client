// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <atomic>
#include <cstddef>
#include <cstring>
#include <cstdlib>

namespace {
std::atomic<std::size_t> attempts{};
unsigned patched{};
SOCKET WSAAPI denied_socket(int, int, int) { ++attempts; WSASetLastError(WSAEACCES); return INVALID_SOCKET; }
int WSAAPI denied_connect(SOCKET, const sockaddr*, int) { ++attempts; WSASetLastError(WSAEACCES); return SOCKET_ERROR; }
int WSAAPI denied_resolve(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA* out) {
    ++attempts; if (out) *out = nullptr; return EAI_FAIL;
}
struct Guard {
    Guard() {
        auto* base = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
        const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(base);
        const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        const auto& directory = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
        if (!directory.VirtualAddress) std::abort();
        auto* imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + directory.VirtualAddress);
        const auto winsock = GetModuleHandleW(L"ws2_32.dll");
        const auto original_socket = reinterpret_cast<ULONG_PTR>(GetProcAddress(winsock, "socket"));
        const auto original_connect = reinterpret_cast<ULONG_PTR>(GetProcAddress(winsock, "connect"));
        const auto original_resolve = reinterpret_cast<ULONG_PTR>(GetProcAddress(winsock, "getaddrinfo"));
        for (; imports->Name; ++imports) {
            if (!imports->OriginalFirstThunk) continue;
            auto* names = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imports->OriginalFirstThunk);
            auto* slots = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imports->FirstThunk);
            for (; names->u1.AddressOfData; ++names, ++slots) {
                ULONG_PTR replacement{};
                // Compare loader-resolved addresses, including ordinal imports.
                if (original_socket && slots->u1.Function == original_socket) replacement = reinterpret_cast<ULONG_PTR>(&denied_socket);
                else if (original_connect && slots->u1.Function == original_connect) replacement = reinterpret_cast<ULONG_PTR>(&denied_connect);
                else if (original_resolve && slots->u1.Function == original_resolve) replacement = reinterpret_cast<ULONG_PTR>(&denied_resolve);
                if (!replacement) continue;
                DWORD previous{}, ignored{};
                if (!VirtualProtect(&slots->u1.Function, sizeof(slots->u1.Function), PAGE_READWRITE, &previous)) std::abort();
                slots->u1.Function = replacement;
                if (!VirtualProtect(&slots->u1.Function, sizeof(slots->u1.Function), previous, &ignored)) std::abort();
                ++patched;
            }
        }
    }
} guard;
}
std::size_t network_attempts() noexcept { return attempts.load(); }
extern "C" void contract_network_reset() noexcept { attempts = 0; }
extern "C" int contract_network_positive() noexcept {
    const auto before = attempts.load();
    // Keep an actual executable import and verify interception before libc/OS.
    const auto result = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    return patched > 0 && result == INVALID_SOCKET && attempts == before + 1 ? 0 : 1;
}
