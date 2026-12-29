// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_WINDOWS_UDP_FAULTS_HPP
#define WGC_WINDOWS_UDP_FAULTS_HPP
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <atomic>
namespace faults {
enum class Step { none, startup, version, socket, options, nonblocking, bind, connect, name, zero_port,
                  send, receive, select_event, enum_event };
inline std::atomic<Step> step{Step::none};
inline std::atomic<int> code{WSAENOBUFS};
inline std::atomic<bool> allocation{false}, short_send{false};
inline std::atomic<unsigned> startups{0}, cleanups{0}, sockets{0}, closes{0}, sends{0};
inline std::atomic<bool> inherited{false}, overlapped{false};
inline std::atomic<SOCKET> last_socket{INVALID_SOCKET};
inline std::atomic<HANDLE> last_event{nullptr};
inline std::atomic<unsigned> receives{0}, spurious{0};
inline std::atomic<DWORD> create_error{0}, wait_error{0};
inline std::atomic<bool> clock_error{false}, truncated{false}, off_source{false};
inline std::atomic<int> read_error{0};
struct Observation {
    HANDLE entered{}, ready{}, release{};
    bool hold_return{};
    std::atomic<unsigned> calls{0}, inflight{0};
    std::atomic<bool> gate_timeout{false};
};
inline std::atomic<Observation*> waiting{nullptr}, receiving{nullptr};
int WSAAPI startup(WORD, LPWSADATA) noexcept;
int WSAAPI cleanup() noexcept;
SOCKET WSAAPI socket(int, int, int, LPWSAPROTOCOL_INFOW, GROUP, DWORD) noexcept;
int WSAAPI close(SOCKET) noexcept;
int WSAAPI options(SOCKET, int, int, const char*, int) noexcept;
int WSAAPI nonblocking(SOCKET, long, u_long*) noexcept;
int WSAAPI bind(SOCKET, const sockaddr*, int) noexcept;
int WSAAPI connect(SOCKET, const sockaddr*, int) noexcept;
int WSAAPI name(SOCKET, sockaddr*, int*) noexcept;
int WSAAPI send(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE) noexcept;
int WSAAPI receive(SOCKET, char*, int, int, sockaddr*, int*) noexcept;
int WSAAPI select_event(SOCKET, WSAEVENT, long) noexcept;
int WSAAPI enum_event(SOCKET, WSAEVENT, LPWSANETWORKEVENTS) noexcept;
HANDLE WINAPI create_event(LPSECURITY_ATTRIBUTES, BOOL, BOOL, LPCWSTR) noexcept;
DWORD WINAPI wait_multiple(DWORD, const HANDLE*, BOOL, DWORD) noexcept;
BOOL WINAPI query_counter(LARGE_INTEGER*) noexcept;
}
#ifdef WGC_UDP_INJECT
#define WSAStartup faults::startup
#define WSACleanup faults::cleanup
#define WSASocketW faults::socket
#define closesocket faults::close
#define setsockopt faults::options
#define ioctlsocket faults::nonblocking
#define bind faults::bind
#define connect faults::connect
#define getsockname faults::name
#define WSASend faults::send
#define recvfrom faults::receive
#define WSAEventSelect faults::select_event
#define WSAEnumNetworkEvents faults::enum_event
#define CreateEventW faults::create_event
#define WaitForMultipleObjects faults::wait_multiple
#define QueryPerformanceCounter faults::query_counter
#endif
#endif
