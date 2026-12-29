// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include <winsock2.h>
#include <ws2tcpip.h>
#include "native.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <new>

namespace wgc::platform {
namespace {
Status socket_error(int code) noexcept {
    switch (code) {
    case WSAEINVAL: case WSAEAFNOSUPPORT: case WSAEDESTADDRREQ:
    case WSAEFAULT: case WSAEMSGSIZE: return Status::invalid_argument;
    case WSAEACCES: return Status::denied;
    case WSAEWOULDBLOCK: case WSAENOBUFS: case WSAEMFILE:
    case WSA_NOT_ENOUGH_MEMORY: return Status::exhausted;
    case WSAENOTSOCK: case WSAESHUTDOWN: return Status::closed;
    default: return Status::system_error;
    }
}
bool encode(Endpoint peer, sockaddr_storage& storage, int& length) noexcept {
    if (!peer.port) return false;
    const auto& bytes = peer.address.octets;
    if (std::all_of(bytes.begin(), bytes.end(), [](auto b) { return b == std::byte{}; })) return false;
    if (peer.address.family == AddressFamily::ipv4) {
        if (std::any_of(bytes.begin() + 4, bytes.end(), [](auto b) { return b != std::byte{}; })) return false;
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_port = htons(peer.port);
        std::memcpy(&address.sin_addr, bytes.data(), 4);
        std::memcpy(&storage, &address, sizeof(address));
        length = sizeof(address);
    } else if (peer.address.family == AddressFamily::ipv6) {
        if ((bytes[0] == std::byte{0xfe} && (std::to_integer<unsigned>(bytes[1]) & 0xc0) == 0x80) ||
            (std::all_of(bytes.begin(), bytes.begin() + 10, [](auto b) { return b == std::byte{}; }) &&
             bytes[10] == std::byte{0xff} && bytes[11] == std::byte{0xff})) return false;
        sockaddr_in6 address{};
        address.sin6_family = AF_INET6;
        address.sin6_port = htons(peer.port);
        std::memcpy(&address.sin6_addr, bytes.data(), 16);
        std::memcpy(&storage, &address, sizeof(address));
        length = sizeof(address);
    } else return false;
    return true;
}
bool same_source(const sockaddr_storage& source, int length, const sockaddr_storage& peer) noexcept {
    if (source.ss_family != peer.ss_family) return false;
    if (source.ss_family == AF_INET) {
        if (length < static_cast<int>(sizeof(sockaddr_in))) return false;
        const auto& a = reinterpret_cast<const sockaddr_in&>(source);
        const auto& b = reinterpret_cast<const sockaddr_in&>(peer);
        return a.sin_port == b.sin_port && a.sin_addr.s_addr == b.sin_addr.s_addr;
    }
    if (length < static_cast<int>(sizeof(sockaddr_in6))) return false;
    const auto& a = reinterpret_cast<const sockaddr_in6&>(source);
    const auto& b = reinterpret_cast<const sockaddr_in6&>(peer);
    return a.sin6_port == b.sin6_port && a.sin6_scope_id == 0 &&
           std::memcmp(&a.sin6_addr, &b.sin6_addr, sizeof(a.sin6_addr)) == 0;
}
}
struct Udp::Impl {
    bool winsock{};
    SOCKET socket{INVALID_SOCKET};
    sockaddr_storage peer{};
    std::uint16_t port{};
    windows_detail::Handle readable;
    // One receiver; native truncation and errors never modify caller bytes.
    std::array<std::byte, maximum_datagram + 1> incoming{};
    ~Impl() {
        if (socket != INVALID_SOCKET) (void)::closesocket(socket);
        readable.reset();
        if (winsock) (void)::WSACleanup();
    }
};
Udp::Udp() noexcept = default;
Udp::~Udp() = default;
Udp::Udp(Udp&&) noexcept = default;
Udp& Udp::operator=(Udp&&) noexcept = default;
Status Udp::open(Endpoint peer) noexcept {
    if (impl_) return Status::invalid_argument;
    sockaddr_storage remote{};
    int length{};
    if (!encode(peer, remote, length)) return Status::invalid_argument;
    auto next = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!next) return Status::exhausted;
    WSADATA data{};
    const int startup = ::WSAStartup(MAKEWORD(2, 2), &data);
    if (startup) return socket_error(startup);
    next->winsock = true;
    if (data.wVersion != MAKEWORD(2, 2)) return Status::system_error;
    const int family = remote.ss_family;
    // Synchronous nonblocking I/O has no outstanding completion/buffer lifetime.
    next->socket = ::WSASocketW(family, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
    if (next->socket == INVALID_SOCKET) return socket_error(::WSAGetLastError());
    if (family == AF_INET6) {
        const DWORD one = 1;
        if (::setsockopt(next->socket, IPPROTO_IPV6, IPV6_V6ONLY,
                         reinterpret_cast<const char*>(&one), sizeof(one)) == SOCKET_ERROR)
            return socket_error(::WSAGetLastError());
    }
    u_long nonblocking = 1;
    if (::ioctlsocket(next->socket, FIONBIO, &nonblocking) == SOCKET_ERROR)
        return socket_error(::WSAGetLastError());
    sockaddr_storage local{};
    local.ss_family = static_cast<ADDRESS_FAMILY>(family);
    if (::bind(next->socket, reinterpret_cast<const sockaddr*>(&local), length) == SOCKET_ERROR)
        return socket_error(::WSAGetLastError());
    for (;;) {
        if (::connect(next->socket, reinterpret_cast<const sockaddr*>(&remote), length) == 0) break;
        const auto code = ::WSAGetLastError();
        if (code != WSAEINTR) return socket_error(code);
    }
    int local_length = sizeof(local);
    if (::getsockname(next->socket, reinterpret_cast<sockaddr*>(&local), &local_length) == SOCKET_ERROR)
        return socket_error(::WSAGetLastError());
    if (local_length != length || local.ss_family != remote.ss_family) return Status::system_error;
    next->port = family == AF_INET ? ntohs(reinterpret_cast<const sockaddr_in&>(local).sin_port)
                                 : ntohs(reinterpret_cast<const sockaddr_in6&>(local).sin6_port);
    if (!next->port) return Status::system_error;
    next->peer = remote;
    next->readable = windows_detail::Handle(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!next->readable.get()) return windows_detail::error(::GetLastError());
    if (::WSAEventSelect(next->socket, next->readable.get(), FD_READ | FD_CLOSE) == SOCKET_ERROR)
        return socket_error(::WSAGetLastError());
    impl_ = std::move(next);
    return Status::ok;
}
Status Udp::local_port(std::uint16_t& out) const noexcept {
    out = impl_ ? impl_->port : 0;
    return impl_ ? Status::ok : Status::closed;
}
Status Udp::send(std::span<const std::byte> bytes) noexcept {
    if (!impl_) return Status::closed;
    if (bytes.empty() || bytes.size() > maximum_datagram) return Status::invalid_argument;
    for (;;) {
        WSABUF part{static_cast<ULONG>(bytes.size()), const_cast<char*>(reinterpret_cast<const char*>(bytes.data()))};
        DWORD sent{};
        if (::WSASend(impl_->socket, &part, 1, &sent, 0, nullptr, nullptr) == 0)
            return sent == bytes.size() ? Status::ok : Status::system_error;
        const auto code = ::WSAGetLastError();
        if (code != WSAEINTR) return socket_error(code);
    }
}
Status Udp::receive(std::span<std::byte> buffer, std::size_t& count,
                    Deadline deadline, const Cancellation& cancel) noexcept {
    count = 0;
    if (!impl_) return Status::closed;
    if (buffer.empty() || !cancel.impl_) return Status::invalid_argument;
    for (;;) {
        if (cancel.requested()) return Status::cancelled;
        sockaddr_storage source{};
        int length = sizeof(source);
        const auto received = ::recvfrom(impl_->socket, reinterpret_cast<char*>(impl_->incoming.data()),
                                         static_cast<int>(impl_->incoming.size()), 0,
                                         reinterpret_cast<sockaddr*>(&source), &length);
        const auto code = received == SOCKET_ERROR ? ::WSAGetLastError() : 0;
        if (cancel.requested()) return Status::cancelled;
        if (received >= 0) {
            if (!same_source(source, length, impl_->peer)) continue;
            if (!received || static_cast<std::size_t>(received) > maximum_datagram) return Status::invalid_datagram;
            count = static_cast<std::size_t>(received);
            if (count > buffer.size()) return Status::buffer_too_small;
            std::copy_n(impl_->incoming.begin(), count, buffer.begin());
            return Status::ok;
        }
        // WSAEMSGSIZE consumes the whole UDP frame, even though its prefix was
        // written to private staging. It is not a failed caller argument.
        if (code == WSAEMSGSIZE) return Status::invalid_datagram;
        if (code == WSAEINTR) continue;
        if (code != WSAEWOULDBLOCK) return socket_error(code);
        WSANETWORKEVENTS events{};
        if (::WSAEnumNetworkEvents(impl_->socket, impl_->readable.get(), &events) == SOCKET_ERROR)
            return socket_error(::WSAGetLastError());
        if (cancel.requested()) return Status::cancelled;
        if (events.lNetworkEvents & FD_READ) {
            if (events.iErrorCode[FD_READ_BIT]) return socket_error(events.iErrorCode[FD_READ_BIT]);
            continue; // Readiness wins even if the absolute deadline expired.
        }
        if (events.lNetworkEvents & FD_CLOSE) {
            const auto closed = events.iErrorCode[FD_CLOSE_BIT];
            return closed ? socket_error(closed) : Status::closed;
        }
        DWORD milliseconds{};
        const auto status = windows_detail::timeout(deadline, milliseconds);
        if (status != Status::ok) return status;
        if (!milliseconds) return cancel.requested() ? Status::cancelled : Status::timed_out;
        const HANDLE handles[]{cancel.impl_->wake.get(), impl_->readable.get()};
        const auto result = ::WaitForMultipleObjects(2, handles, FALSE, milliseconds);
        const auto wait_error = result == WAIT_FAILED ? ::GetLastError() : 0;
        if (cancel.requested()) return Status::cancelled;
        if (result == WAIT_FAILED) return windows_detail::error(wait_error);
        if (result != WAIT_OBJECT_0 && result != WAIT_OBJECT_0 + 1 && result != WAIT_TIMEOUT)
            return Status::system_error;
        // Retry on wake/timeout with the original absolute deadline, checking
        // cancellation and consuming complete readiness before deadline expiry.
    }
}
void Udp::close() noexcept { impl_.reset(); }
} // namespace wgc::platform
