// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "config_backend.hpp"
#include "vendor_prefix.h"
extern "C" {
#include <sodium.h>
#include "crypto_scalarmult/curve25519/ref10/x25519_ref10.h"
}
#include <array>

namespace wgc::config_backend {
wgc_error validate_keys(std::span<const std::byte, 32> private_key,
                        std::span<const std::byte, 32> peer_key) noexcept {
    static_assert(crypto_scalarmult_curve25519_BYTES == 32);
    static_assert(crypto_scalarmult_curve25519_SCALARBYTES == 32);
    // At the exact locked pin this upstream table is immutable after static
    // initialization. Do not initialize sodium or access mutable dispatch here.
    // Keep the public backend's return and zero-result checks unchanged.
    const auto& implementation = crypto_scalarmult_curve25519_ref10_implementation;
    if (implementation.mult == nullptr) return WGC_INTERNAL;
    std::array<unsigned char, 32> shared{};
    struct Wipe {
        std::array<unsigned char, 32>& bytes;
        ~Wipe() noexcept { sodium_memzero(bytes.data(), bytes.size()); }
    } cleanup{shared};
    if (implementation.mult(shared.data(),
            reinterpret_cast<const unsigned char*>(private_key.data()),
            reinterpret_cast<const unsigned char*>(peer_key.data())) != 0 ||
        sodium_is_zero(shared.data(), shared.size()) != 0) return WGC_INVALID;
    return WGC_OK;
}
void wipe(std::span<std::byte> bytes) noexcept {
    sodium_memzero(bytes.data(), bytes.size());
}
}
