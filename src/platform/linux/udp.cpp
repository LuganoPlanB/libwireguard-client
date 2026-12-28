// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "native.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <new>
#include <netinet/in.h>
#include <sys/socket.h>

namespace wgc::platform {
using namespace linux_detail;
namespace {
bool encode(Endpoint peer, sockaddr_storage& storage, socklen_t& length) noexcept {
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
        // Scope-dependent and mapped peers have no representation in our contract.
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
bool same_source(const sockaddr_storage& source, socklen_t length,
                 const sockaddr_storage& peer) noexcept {
    if (source.ss_family != peer.ss_family) return false;
    if (source.ss_family == AF_INET) {
        if (length < sizeof(sockaddr_in)) return false;
        const auto& a = reinterpret_cast<const sockaddr_in&>(source);
        const auto& b = reinterpret_cast<const sockaddr_in&>(peer);
        return a.sin_port == b.sin_port && a.sin_addr.s_addr == b.sin_addr.s_addr;
    }
    if (length < sizeof(sockaddr_in6)) return false;
    const auto& a = reinterpret_cast<const sockaddr_in6&>(source);
    const auto& b = reinterpret_cast<const sockaddr_in6&>(peer);
    return a.sin6_port == b.sin6_port && a.sin6_scope_id == 0 &&
           std::memcmp(&a.sin6_addr, &b.sin6_addr, sizeof(a.sin6_addr)) == 0;
}
Status io_error(int value) noexcept {
    if (value == EBADF || value == ENOTSOCK) return Status::closed;
    return error(value);
}
}
struct Udp::Impl {
    Descriptor socket;
    sockaddr_storage peer{};
    std::uint16_t port{};
    // One receiver; staging preserves the caller buffer on truncation/error.
    std::array<std::byte, maximum_datagram + 1> incoming{};
};
Udp::Udp() noexcept = default;
Udp::~Udp() = default;
Udp::Udp(Udp&&) noexcept = default;
Udp& Udp::operator=(Udp&&) noexcept = default;
Status Udp::open(Endpoint peer) noexcept {
    if (impl_) return Status::invalid_argument;
    sockaddr_storage remote{};
    socklen_t length{};
    if (!encode(peer, remote, length)) return Status::invalid_argument;
    auto next = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!next) return Status::exhausted;
    const int family = remote.ss_family;
    next->socket = Descriptor(::socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, IPPROTO_UDP));
    if (next->socket.get() < 0) return error(errno);
    if (family == AF_INET6) {
        const int one = 1;
        if (::setsockopt(next->socket.get(), IPPROTO_IPV6, IPV6_V6ONLY, &one, sizeof(one)) != 0)
            return error(errno);
    }
    sockaddr_storage local{};
    local.ss_family = static_cast<sa_family_t>(family);
    if (::bind(next->socket.get(), reinterpret_cast<const sockaddr*>(&local), length) != 0) return error(errno);
    for (;;) {
        if (::connect(next->socket.get(), reinterpret_cast<const sockaddr*>(&remote), length) == 0) break;
        if (errno != EINTR) return error(errno);
    }
    socklen_t local_length = sizeof(local);
    if (::getsockname(next->socket.get(), reinterpret_cast<sockaddr*>(&local), &local_length) != 0) return error(errno);
    next->port = family == AF_INET ? ntohs(reinterpret_cast<const sockaddr_in&>(local).sin_port)
                                 : ntohs(reinterpret_cast<const sockaddr_in6&>(local).sin6_port);
    if (!next->port) return Status::system_error;
    next->peer = remote;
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
        const auto sent = ::send(impl_->socket.get(), bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (sent >= 0) return static_cast<std::size_t>(sent) == bytes.size() ? Status::ok : Status::system_error;
        if (errno != EINTR) return io_error(errno);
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
        iovec part{impl_->incoming.data(), impl_->incoming.size()};
        msghdr message{};
        message.msg_name = &source; message.msg_namelen = sizeof(source);
        message.msg_iov = &part; message.msg_iovlen = 1;
        const auto received = ::recvmsg(impl_->socket.get(), &message, MSG_DONTWAIT | MSG_TRUNC);
        if (cancel.requested()) return Status::cancelled;
        if (received >= 0) {
            if (!same_source(source, message.msg_namelen, impl_->peer)) continue;
            if (!received || static_cast<std::size_t>(received) > maximum_datagram || (message.msg_flags & MSG_TRUNC))
                return Status::invalid_datagram;
            count = static_cast<std::size_t>(received);
            if (count > buffer.size()) return Status::buffer_too_small;
            std::copy_n(impl_->incoming.begin(), count, buffer.begin());
            return Status::ok;
        }
        if (errno == EINTR) continue;
        if (errno != EAGAIN && errno != EWOULDBLOCK) return io_error(errno);
        int milliseconds{};
        const auto status = timeout(deadline, milliseconds);
        if (status != Status::ok) return status;
        if (!milliseconds) return cancel.requested() ? Status::cancelled : Status::timed_out;
        pollfd descriptors[2]{{cancel.impl_->wake.get(), POLLIN, 0}, {impl_->socket.get(), POLLIN, 0}};
        const int result = ::poll(descriptors, 2, milliseconds);
        if (cancel.requested()) return Status::cancelled;
        if (result < 0 && errno != EINTR) return io_error(errno);
        if (result > 0 && ((descriptors[0].revents | descriptors[1].revents) & (POLLHUP | POLLNVAL)))
            return Status::closed;
        // POLLERR is consumed by recvmsg on the next iteration; no spinning on
        // a pending connected-UDP error. EINTR retains the original deadline.
    }
}
void Udp::close() noexcept { impl_.reset(); }
} // namespace wgc::platform
