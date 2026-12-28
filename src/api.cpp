// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/api_boundary.hpp"
#include "internal/api_operation.hpp"
#include "config.hpp"

extern "C" wgc_error wgc_error_name(wgc_error code, const char **name) {
    if (name == nullptr) return WGC_INVALID;
    return wgc::boundary::call([&] { return wgc::detail::error_name(code, *name); },
                               [&]() noexcept { *name = nullptr; });
}

extern "C" wgc_error wgc_config_validate(const wgc_config* config) {
    return wgc::boundary::call([&] {
        std::unique_ptr<wgc::ConfigSnapshot> snapshot;
        return wgc::make_config_snapshot(config, snapshot);
    }, []() noexcept {});
}
