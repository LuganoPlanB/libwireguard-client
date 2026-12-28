// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/policy.hpp"
#include <algorithm>

namespace wgc {
namespace {
unsigned octet(const Address& address, std::size_t index) noexcept {
    return std::to_integer<unsigned>(address.octets[index]);
}
bool zero(const Address& address, std::size_t first, std::size_t last) noexcept {
    for (auto i = first; i < last; ++i)
        if (address.octets[i] != std::byte{}) return false;
    return true;
}
bool address_shape(const Address& address) noexcept {
    if (address.family == AddressFamily::ipv4) return zero(address, 4, 16);
    return address.family == AddressFamily::ipv6;
}
bool shape(const Address& address) noexcept {
    if (!address_shape(address)) return false;
    if (address.family == AddressFamily::ipv4) return true;
    return !(zero(address, 0, 10) && octet(address, 10) == 255 && octet(address, 11) == 255) &&
        !(octet(address, 0) == 0xfe && (octet(address, 1) & 0xc0) == 0x80);
}
bool enabled(AddressFamily family, const ConfigView& config) noexcept {
    return std::any_of(config.local_addresses.begin(), config.local_addresses.end(),
        [family](const Address& local) { return local.family == family && inner_unicast(local); });
}
bool normalized(const Prefix& prefix) noexcept {
    // A normalized prefix representative is not a concrete destination:
    // feff::/9 becomes fe80::/9 but also covers unscoped unicast fec0::.
    if (!address_shape(prefix.network)) return false;
    const auto size = prefix.network.family == AddressFamily::ipv4 ? 4u : 16u;
    if (prefix.length > size * 8) return false;
    for (std::size_t i = 0; i < size; ++i) {
        const auto remaining = static_cast<int>(prefix.length) - static_cast<int>(i * 8);
        const auto mask = remaining >= 8 ? 255u : remaining <= 0 ? 0u : (255u << (8 - remaining)) & 255u;
        if ((octet(prefix.network, i) & ~mask) != 0) return false;
    }
    return true;
}
bool valid_policy(const ConfigView& config) noexcept {
    if (config.local_addresses.empty()) return false;
    for (const auto& local : config.local_addresses)
        if (!inner_unicast(local)) return false;
    for (const auto& prefix : config.allowed)
        if (!normalized(prefix) || !enabled(prefix.network.family, config)) return false;
    return true;
}
}

bool inner_unicast(const Address& address) noexcept {
    if (!shape(address)) return false;
    if (address.family == AddressFamily::ipv4)
        return octet(address, 0) != 0 && octet(address, 0) != 127 && octet(address, 0) < 224;
    return !zero(address, 0, 16) && octet(address, 0) != 255 &&
        !(zero(address, 0, 15) && octet(address, 15) == 1);
}

bool cidr_contains(const Prefix& prefix, const Address& address) noexcept {
    if (!shape(address) || !address_shape(prefix.network) || address.family != prefix.network.family)
        return false;
    const auto size = address.family == AddressFamily::ipv4 ? 4u : 16u;
    if (prefix.length > size * 8) return false;
    const auto whole = static_cast<std::size_t>(prefix.length / 8);
    const auto bits = prefix.length % 8;
    for (std::size_t i = 0; i < whole; ++i)
        if (address.octets[i] != prefix.network.octets[i]) return false;
    if (bits == 0) return true;
    const auto mask = (255u << (8 - bits)) & 255u;
    return (octet(address, whole) & mask) == (octet(prefix.network, whole) & mask);
}

Status check_destination(const Address& address, const ConfigView& config) noexcept {
    if (!inner_unicast(address) || !valid_policy(config) || !enabled(address.family, config))
        return Status::denied;
    for (const auto& prefix : config.allowed)
        if (cidr_contains(prefix, address)) return Status::ok;
    return Status::denied;
}

Status check_inner_source(const Address& address, const ConfigView& config) noexcept {
    return check_destination(address, config);
}

Status check_local_source(const Address& address, const ConfigView& config) noexcept {
    if (!inner_unicast(address) || !valid_policy(config)) return Status::denied;
    for (const auto& local : config.local_addresses)
        if (local.family == address.family && local.octets == address.octets) return Status::ok;
    return Status::denied;
}

Status engine_allowed_ips(const ConfigView& config, std::span<Prefix> output,
                          std::size_t& count) noexcept {
    count = 0;
    if (!valid_policy(config) || config.allowed.empty()) return Status::denied;
    if (output.size() < config.allowed.size()) return Status::buffer_too_small;
    std::copy(config.allowed.begin(), config.allowed.end(), output.begin());
    count = config.allowed.size();
    return Status::ok;
}
}
