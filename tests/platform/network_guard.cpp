// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network_guard.hpp"
#include <atomic>
#include <ctime>
// Opaque Linux x86_64 ABI types; never shared with library code.
struct sockaddr;
struct msghdr;
struct mmsghdr;
struct addrinfo;
struct hostent;
namespace { std::atomic<std::size_t> attempts{}; }
std::size_t network_attempts() noexcept { return attempts.load(); }
// Test-only linker interception. No wrapper forwards to libc or a syscall.
// Any direct call makes a contract test fail its final attempts == 0 check.
#define WGC_DENY_NETWORK(type, name, args, failure) \
    extern "C" type __wrap_##name args noexcept { ++attempts; return failure; }
WGC_DENY_NETWORK(int, socket, (int, int, int), -1)
WGC_DENY_NETWORK(int, socketpair, (int, int, int, int*), -1)
WGC_DENY_NETWORK(int, connect, (int, const sockaddr*, unsigned int), -1)
WGC_DENY_NETWORK(int, bind, (int, const sockaddr*, unsigned int), -1)
WGC_DENY_NETWORK(int, listen, (int, int), -1)
WGC_DENY_NETWORK(int, accept, (int, sockaddr*, unsigned int*), -1)
WGC_DENY_NETWORK(int, accept4, (int, sockaddr*, unsigned int*, int), -1)
WGC_DENY_NETWORK(std::ptrdiff_t, send, (int, const void*, std::size_t, int), -1)
WGC_DENY_NETWORK(std::ptrdiff_t, sendto, (int, const void*, std::size_t, int, const sockaddr*, unsigned int), -1)
WGC_DENY_NETWORK(std::ptrdiff_t, sendmsg, (int, const msghdr*, int), -1)
WGC_DENY_NETWORK(int, sendmmsg, (int, mmsghdr*, unsigned int, int), -1)
WGC_DENY_NETWORK(std::ptrdiff_t, recv, (int, void*, std::size_t, int), -1)
WGC_DENY_NETWORK(std::ptrdiff_t, recvfrom, (int, void*, std::size_t, int, sockaddr*, unsigned int*), -1)
WGC_DENY_NETWORK(std::ptrdiff_t, recvmsg, (int, msghdr*, int), -1)
WGC_DENY_NETWORK(int, recvmmsg, (int, mmsghdr*, unsigned int, int, timespec*), -1)
WGC_DENY_NETWORK(int, getaddrinfo, (const char*, const char*, const addrinfo*, addrinfo**), -1)
WGC_DENY_NETWORK(hostent*, gethostbyname, (const char*), nullptr)
WGC_DENY_NETWORK(hostent*, gethostbyname2, (const char*, int), nullptr)
WGC_DENY_NETWORK(long, syscall, (long, ...), -1)
#undef WGC_DENY_NETWORK
