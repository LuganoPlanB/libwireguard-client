// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "faults.hpp"
#include <new>
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    if (faults::allocation.exchange(false)) return nullptr;
    try { return ::operator new(size); } catch (...) { return nullptr; }
}
namespace faults {
bool fail(Step value) noexcept {
    auto expected = value;
    if (!step.compare_exchange_strong(expected, Step::none)) return false;
    ::WSASetLastError(code.load()); return true;
}
int WSAAPI startup(WORD version, LPWSADATA data) noexcept {
    if (fail(Step::startup)) return code.load();
    const auto result = ::WSAStartup(version, data);
    if (!result) { ++startups; if (fail(Step::version)) data->wVersion = MAKEWORD(1, 1); }
    return result;
}
int WSAAPI cleanup() noexcept { ++cleanups; return ::WSACleanup(); }
SOCKET WSAAPI socket(int family, int type, int protocol, LPWSAPROTOCOL_INFOW info, GROUP group, DWORD flags) noexcept {
    if (fail(Step::socket)) return INVALID_SOCKET;
    const auto result = ::WSASocketW(family, type, protocol, info, group, flags);
    if (result != INVALID_SOCKET) {
        ++sockets;
        last_socket = result;
        DWORD observed{};
        if (!::GetHandleInformation(reinterpret_cast<HANDLE>(result), &observed) || (observed & HANDLE_FLAG_INHERIT))
            inherited = true;
        if (flags & WSA_FLAG_OVERLAPPED) overlapped = true;
    }
    return result;
}
int WSAAPI close(SOCKET socket) noexcept { ++closes; return ::closesocket(socket); }
int WSAAPI options(SOCKET socket, int level, int option, const char* value, int size) noexcept {
    if (fail(Step::options)) return SOCKET_ERROR;
    return ::setsockopt(socket, level, option, value, size);
}
int WSAAPI nonblocking(SOCKET socket, long command, u_long* value) noexcept {
    if (fail(Step::nonblocking)) return SOCKET_ERROR;
    return ::ioctlsocket(socket, command, value);
}
int WSAAPI bind(SOCKET socket, const sockaddr* address, int size) noexcept {
    if (fail(Step::bind)) return SOCKET_ERROR;
    return ::bind(socket, address, size);
}
int WSAAPI connect(SOCKET socket, const sockaddr* address, int size) noexcept {
    if (fail(Step::connect)) return SOCKET_ERROR;
    return ::connect(socket, address, size);
}
int WSAAPI name(SOCKET socket, sockaddr* address, int* size) noexcept {
    if (fail(Step::name)) return SOCKET_ERROR;
    const auto result = ::getsockname(socket, address, size);
    if (!result && fail(Step::zero_port)) {
        if (address->sa_family == AF_INET) reinterpret_cast<sockaddr_in*>(address)->sin_port = 0;
        else reinterpret_cast<sockaddr_in6*>(address)->sin6_port = 0;
    }
    return result;
}
int WSAAPI send(SOCKET socket, LPWSABUF parts, DWORD count, LPDWORD sent, DWORD flags,
                LPWSAOVERLAPPED pending, LPWSAOVERLAPPED_COMPLETION_ROUTINE completion) noexcept {
    ++sends;
    if (fail(Step::send)) return SOCKET_ERROR;
    if (short_send.exchange(false)) { *sent = parts[0].len - 1; return 0; }
    return ::WSASend(socket, parts, count, sent, flags, pending, completion);
}
void entered(Observation* observed) noexcept {
    if (!observed) return;
    ++observed->inflight; ++observed->calls; (void)::SetEvent(observed->entered);
}
void leaving(Observation* observed) noexcept {
    if (!observed) return;
    if (observed->hold_return) {
        (void)::SetEvent(observed->ready);
        if (::WaitForSingleObject(observed->release, 2000) != WAIT_OBJECT_0) observed->gate_timeout = true;
    }
    --observed->inflight;
}
int WSAAPI receive(SOCKET socket, char* buffer, int capacity, int flags, sockaddr* source, int* length) noexcept {
    ++receives;
    if (fail(Step::receive)) return SOCKET_ERROR;
    const auto result = ::recvfrom(socket, buffer, capacity, flags, source, length);
    const auto native_error = ::WSAGetLastError();
    auto* observed = result >= 0 ? receiving.load() : nullptr;
    entered(observed);
    if (result >= 0 && off_source.exchange(false)) {
        if (source->sa_family == AF_INET) ++reinterpret_cast<sockaddr_in*>(source)->sin_port;
        else ++reinterpret_cast<sockaddr_in6*>(source)->sin6_port;
    }
    const auto dropped = result >= 0 && truncated.exchange(false);
    leaving(observed);
    ::WSASetLastError(dropped ? WSAEMSGSIZE : native_error);
    return dropped ? SOCKET_ERROR : result;
}
int WSAAPI select_event(SOCKET socket, WSAEVENT event, long mask) noexcept {
    if (fail(Step::select_event)) return SOCKET_ERROR;
    return ::WSAEventSelect(socket, event, mask);
}
int WSAAPI enum_event(SOCKET socket, WSAEVENT event, LPWSANETWORKEVENTS events) noexcept {
    if (fail(Step::enum_event)) return SOCKET_ERROR;
    const auto injected_error = read_error.exchange(0);
    if (injected_error) { *events = {}; events->lNetworkEvents = FD_READ; events->iErrorCode[FD_READ_BIT] = injected_error; return 0; }
    return ::WSAEnumNetworkEvents(socket, event, events);
}
HANDLE WINAPI create_event(LPSECURITY_ATTRIBUTES attributes, BOOL manual, BOOL initial, LPCWSTR name) noexcept {
    const auto injected_error = create_error.exchange(0);
    if (injected_error) { ::SetLastError(injected_error); return nullptr; }
    const auto event = ::CreateEventW(attributes, manual, initial, name);
    last_event = event; return event;
}
DWORD WINAPI wait_multiple(DWORD count, const HANDLE* handles, BOOL all, DWORD duration) noexcept {
    auto* observed = waiting.load(); entered(observed);
    DWORD result{};
    const auto injected_error = wait_error.exchange(0);
    if (injected_error) { ::SetLastError(injected_error); result = WAIT_FAILED; }
    else if (spurious.load() != 0) { spurious.fetch_sub(1); result = WAIT_OBJECT_0 + 1; }
    else result = ::WaitForMultipleObjects(count, handles, all, duration);
    const auto error = ::GetLastError(); leaving(observed); ::SetLastError(error);
    return result;
}
BOOL WINAPI query_counter(LARGE_INTEGER* out) noexcept {
    if (clock_error.exchange(false)) return FALSE;
    return ::QueryPerformanceCounter(out);
}
}
