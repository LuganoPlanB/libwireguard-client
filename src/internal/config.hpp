// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_CONFIG_HPP
#define WGC_INTERNAL_CONFIG_HPP
#include "types.hpp"
#include <array>
#include <span>

namespace wgc {
// Borrowed view into an owned validated snapshot. It copies no keys. The
// snapshot must outlive every consumer; asynchronous work never borrows app data.
struct ConfigView {
    Endpoint peer{};
    std::span<const std::byte> private_key;
    std::span<const std::byte> peer_key;
    std::span<const std::byte> preshared_key;
    std::span<const Prefix> allowed;
    std::span<const Address> local_addresses;
    std::span<const Endpoint> dns_servers;
    std::uint32_t mtu{};
    std::uint32_t keepalive_seconds{};
    std::size_t queue_packet_limit{};
    std::size_t queue_byte_limit{};
};
// Borrowed views are produced only by a validated owned ConfigSnapshot.
} // namespace wgc
#endif
