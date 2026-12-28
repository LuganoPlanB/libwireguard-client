// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_CONFIG_BACKEND_HPP
#define WGC_INTERNAL_CONFIG_BACKEND_HPP
#include "wireguard_client.h"
#include <cstddef>
#include <span>
namespace wgc::config_backend {
// Narrow vendor boundary; no initialization, entropy, transport or resolver.
[[nodiscard]] wgc_error validate_keys(std::span<const std::byte, 32> private_key,
                                    std::span<const std::byte, 32> peer_key) noexcept;
void wipe(std::span<std::byte> bytes) noexcept;
}
#endif
