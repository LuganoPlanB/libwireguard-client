// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_CONFIG_HPP
#define WGC_CONFIG_HPP
#include "internal/config.hpp"
#include "wireguard_client.h"
#include <array>
#include <memory>
#include <span>

namespace wgc {
inline constexpr std::size_t maximum_local_addresses = 2;
inline constexpr std::size_t maximum_allowed_prefixes = 256;
inline constexpr std::size_t maximum_config_bytes = 8192;

class ConfigSnapshot final {
public:
    ~ConfigSnapshot() noexcept;
    ConfigSnapshot(const ConfigSnapshot&) = delete;
    ConfigSnapshot& operator=(const ConfigSnapshot&) = delete;
    ConfigSnapshot(ConfigSnapshot&&) = delete;
    ConfigSnapshot& operator=(ConfigSnapshot&&) = delete;
    // View borrows this object's immutable storage, including secret bytes.
    [[nodiscard]] ConfigView view() const noexcept;
private:
    struct Keys {
        std::array<std::byte, 96> bytes{};
        Keys() noexcept = default;
        ~Keys() noexcept;
        Keys(const Keys&) = delete;
        Keys& operator=(const Keys&) = delete;
        Keys(Keys&&) noexcept;
        Keys& operator=(Keys&&) = delete;
    };
    explicit ConfigSnapshot(Keys&&) noexcept;
    friend wgc_error make_config_snapshot(const wgc_config*, std::unique_ptr<ConfigSnapshot>&) noexcept;
    Keys keys_;
    Endpoint peer_{};
    std::array<Address, maximum_local_addresses> local_{};
    std::array<Prefix, maximum_allowed_prefixes> allowed_{};
    std::array<Endpoint, 1> dns_{};
    std::size_t local_count_{}, allowed_count_{}, dns_count_{};
    bool has_psk_{};
    std::uint32_t mtu_{}, keepalive_{};
};
// Always clears output, including allocation/exception failure. The input is
// borrowed only for this call; successful output owns every byte it exposes.
[[nodiscard]] wgc_error make_config_snapshot(const wgc_config*, std::unique_ptr<ConfigSnapshot>&) noexcept;
}
#endif
