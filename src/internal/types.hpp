// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_TYPES_HPP
#define WGC_INTERNAL_TYPES_HPP

#include <array>
#include <cstddef>
#include <cstdint>

namespace wgc {
enum class Status {
    ok, invalid_argument, denied, exhausted, timed_out, cancelled, closed,
    buffer_too_small, system_error,
    invalid_datagram, // receive consumed/dropped a malformed outer frame
    contended, // nonwaiting internal queue inspection; never means empty
    busy, unsupported, reset, dns_failure
};
enum class AddressFamily : std::uint8_t { ipv4, ipv6 };
// Network-order octets; IPv4 occupies the first four, remaining octets are zero.
// No host resolver, native sockaddr, scope identifier or hostname is accepted.
struct Address {
    AddressFamily family{AddressFamily::ipv4};
    std::array<std::byte, 16> octets{};
};
struct Endpoint {
    Address address{};
    std::uint16_t port{}; // Host-order numeric port; zero is invalid for a peer.
};
struct Prefix { Address network{}; std::uint8_t length{}; };
// Monotonic nanoseconds from a backend-private epoch. Never a wall timestamp.
struct Deadline { std::uint64_t nanoseconds{}; };
struct FlowId { std::uint64_t value{}; }; // zero is invalid; stale IDs must fail.
} // namespace wgc
#endif
