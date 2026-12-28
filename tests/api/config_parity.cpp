// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/config_backend.hpp"
#include "vendor_prefix.h"
#include <sodium.h>
#include <array>
#include <cstddef>
#include <cstdio>

int main() {
    // Separate process from all zero-host-operation lanes: initialize the normal
    // public backend, including its ordinary entropy/dispatch behavior.
    if (sodium_init() < 0) return 1;
    std::array<unsigned char, 32> private_key{};
    private_key.fill(7);
    std::array<std::array<unsigned char, 32>, 4> peers{};
    peers[0][0] = 9;
    peers[1][0] = 1;
    peers[3].fill(42);
    for (std::size_t i = 0; i < peers.size(); ++i) {
        std::array<unsigned char, 32> result{};
        const auto public_result = crypto_scalarmult_curve25519(result.data(), private_key.data(), peers[i].data());
        const bool valid = public_result == 0 && sodium_is_zero(result.data(), result.size()) == 0;
        const auto checked = wgc::config_backend::validate_keys(
            std::span<const std::byte, 32>(reinterpret_cast<const std::byte*>(private_key.data()), 32),
            std::span<const std::byte, 32>(reinterpret_cast<const std::byte*>(peers[i].data()), 32));
        sodium_memzero(result.data(), result.size());
        if (checked != (valid ? WGC_OK : WGC_INVALID) || (i == 0 && !valid) ||
            ((i == 1 || i == 2) && valid)) {
            sodium_memzero(private_key.data(), private_key.size());
            std::fprintf(stderr, "backend validation parity case %zu failed\n", i);
            return 2;
        }
    }
    sodium_memzero(private_key.data(), private_key.size());
    return 0;
}
