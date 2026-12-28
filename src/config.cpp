// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "config.hpp"
#include "internal/api_boundary.hpp"
#include "internal/config_backend.hpp"
#include "internal/policy.hpp"
#include <algorithm>
#include <cstring>
#include <utility>

namespace wgc {
namespace {
bool zero(std::span<const std::uint8_t> bytes) noexcept {
    std::uint8_t combined{};
    for (const auto b : bytes) combined |= b;
    return combined == 0;
}
bool shape(const wgc_address& address) noexcept {
    if (address.family == WGC_IPV4)
        return zero(std::span(address.octets).subspan(4));
    if (address.family != WGC_IPV6) return false;
    // Reject mapped IPv4 and link-local addresses: no scope/mapping contract.
    const auto octets = std::span(address.octets);
    if (zero(octets.first(10)) && octets[10] == 255 && octets[11] == 255) return false;
    return !(octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80);
}

bool prefix_valid(const wgc_prefix& prefix) noexcept {
    const auto& address = prefix.address;
    if (address.family == WGC_IPV4)
        return prefix.length <= 32 && zero(std::span(address.octets).subspan(4));
    if (address.family != WGC_IPV6 || prefix.length > 128) return false;
    // Reject only prefixes wholly contained in unsupported concrete-address
    // ranges. Broader routes have the same admission before/after masking host
    // bits, even when their representative looks mapped or scope-dependent.
    const auto bytes = std::span(address.octets);
    if (prefix.length >= 96 && zero(bytes.first(10)) && bytes[10] == 255 && bytes[11] == 255)
        return false;
    return !(prefix.length >= 10 && bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80);
}
bool unicast(const wgc_address& address, bool outer) noexcept {
    if (!shape(address)) return false;
    const auto bytes = std::span(address.octets);
    if (address.family == WGC_IPV4) {
        if (zero(bytes.first(4)) || bytes[0] == 0 || bytes[0] >= 224) return false;
        return outer || bytes[0] != 127;
    }
    if (zero(bytes) || bytes[0] == 255) return false;
    if (!outer && zero(bytes.first(15)) && bytes[15] == 1) return false;
    return true;
}
Address address_value(const wgc_address& input) noexcept {
    Address value;
    value.family = input.family == WGC_IPV4 ? AddressFamily::ipv4 : AddressFamily::ipv6;
    for (std::size_t i = 0; i < value.octets.size(); ++i)
        value.octets[i] = static_cast<std::byte>(input.octets[i]);
    return value;
}
Endpoint endpoint_value(const wgc_endpoint& input) noexcept {
    return {address_value(input.address), input.port};
}
Prefix prefix_value(const wgc_prefix& input) noexcept {
    Prefix value{address_value(input.address), static_cast<std::uint8_t>(input.length)};
    const auto size = input.address.family == WGC_IPV4 ? 4u : 16u;
    for (std::size_t i = 0; i < size; ++i) {
        const auto remaining = static_cast<int>(input.length) - static_cast<int>(i * 8);
        const auto mask = remaining >= 8 ? 255u : remaining <= 0 ? 0u : (255u << (8 - remaining)) & 255u;
        value.network.octets[i] &= static_cast<std::byte>(mask);
    }
    return value;
}
bool endpoint_valid(const wgc_endpoint& endpoint, bool outer) noexcept {
    return endpoint.reserved == 0 && endpoint.port != 0 && unicast(endpoint.address, outer);
}
}

ConfigSnapshot::Keys::~Keys() noexcept { config_backend::wipe(bytes); }
ConfigSnapshot::Keys::Keys(Keys&& other) noexcept : bytes(other.bytes) {
    config_backend::wipe(other.bytes);
}
ConfigSnapshot::ConfigSnapshot(Keys&& keys) noexcept : keys_(std::move(keys)) {}
ConfigSnapshot::~ConfigSnapshot() noexcept = default;

ConfigView ConfigSnapshot::view() const noexcept {
    const auto keys = std::span<const std::byte>(keys_.bytes);
    return {peer_, keys.first(32), keys.subspan(32, 32),
        has_psk_ ? keys.subspan(64, 32) : std::span<const std::byte>{},
        std::span(allowed_).first(allowed_count_), std::span(local_).first(local_count_),
        std::span(dns_).first(dns_count_), mtu_, keepalive_, 256, 1024 * 1024};
}

wgc_error make_config_snapshot(const wgc_config* input, std::unique_ptr<ConfigSnapshot>& out) noexcept {
    static_assert(sizeof(ConfigSnapshot) <= maximum_config_bytes);
    return boundary::call([&]() -> wgc_error {
        if (input == nullptr) return WGC_INVALID;
        std::uint32_t header[2]{};
        std::memcpy(header, input, sizeof(header));
        if (header[0] != sizeof(wgc_config) || header[1] != WGC_ABI_VERSION)
            return WGC_UNSUPPORTED;
        if (input->private_key == nullptr || input->private_key_size != 32 ||
            input->peer_key == nullptr || input->peer_key_size != 32 ||
            (input->preshared_key == nullptr ? input->preshared_key_size != 0 : input->preshared_key_size != 32))
            return WGC_INVALID;
        if (input->local_address_count == 0 || input->local_address_count > maximum_local_addresses ||
            input->allowed_prefix_count == 0 || input->allowed_prefix_count > maximum_allowed_prefixes ||
            input->local_addresses == nullptr || input->allowed_prefixes == nullptr)
            return WGC_INVALID;
        if (!endpoint_valid(input->peer, true) || input->mtu < 576 || input->mtu > 1420 ||
            input->keepalive_seconds > 65535) return WGC_INVALID;
        bool ipv4 = false, ipv6 = false;
        for (std::size_t i = 0; i < input->local_address_count; ++i) {
            const auto& address = input->local_addresses[i];
            if (!unicast(address, false)) return WGC_INVALID;
            bool& family = address.family == WGC_IPV4 ? ipv4 : ipv6;
            if (family) return WGC_INVALID;
            family = true;
        }
        if (ipv6 && input->mtu < 1280) return WGC_INVALID;
        for (std::size_t i = 0; i < input->allowed_prefix_count; ++i) {
            const auto& prefix = input->allowed_prefixes[i];
            if (!prefix_valid(prefix) ||
                (prefix.address.family == WGC_IPV4 ? !ipv4 : !ipv6)) return WGC_INVALID;
        }
        if (input->resolver != nullptr && (!endpoint_valid(*input->resolver, false) ||
            (input->resolver->address.family == WGC_IPV4 ? !ipv4 : !ipv6))) return WGC_INVALID;

        ConfigSnapshot::Keys keys;
        const std::uint8_t* sources[] = {input->private_key, input->peer_key, input->preshared_key};
        for (std::size_t key = 0; key < 3; ++key) {
            if (sources[key] == nullptr) continue;
            if (zero(std::span(sources[key], 32))) return WGC_INVALID;
            for (std::size_t i = 0; i < 32; ++i)
                keys.bytes[key * 32 + i] = static_cast<std::byte>(sources[key][i]);
        }
        const auto bytes = std::span<const std::byte>(keys.bytes);
        const auto checked = config_backend::validate_keys(bytes.first<32>(), bytes.subspan<32, 32>());
        if (checked != WGC_OK) return checked;
        auto candidate = std::unique_ptr<ConfigSnapshot>(new ConfigSnapshot(std::move(keys)));
        candidate->peer_ = endpoint_value(input->peer);
        candidate->local_count_ = input->local_address_count;
        candidate->allowed_count_ = input->allowed_prefix_count;
        candidate->has_psk_ = input->preshared_key != nullptr;
        candidate->mtu_ = input->mtu;
        candidate->keepalive_ = input->keepalive_seconds;
        for (std::size_t i = 0; i < candidate->local_count_; ++i)
            candidate->local_[i] = address_value(input->local_addresses[i]);
        for (std::size_t i = 0; i < candidate->allowed_count_; ++i)
            candidate->allowed_[i] = prefix_value(input->allowed_prefixes[i]);
        if (input->resolver != nullptr) {
            candidate->dns_[0] = endpoint_value(*input->resolver);
            candidate->dns_count_ = 1;
            if (check_destination(candidate->dns_[0].address, candidate->view()) != Status::ok)
                return WGC_DENIED;
        }
        out = std::move(candidate);
        return WGC_OK;
    }, [&]() noexcept { out.reset(); });
}
}
