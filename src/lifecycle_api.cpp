// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/api_boundary.hpp"
#include "internal/tunnel.hpp"
#include "internal/api_handles.hpp"
#include "config.hpp"
#include <cstring>

namespace {
wgc_error map(wgc::Status value) noexcept {
    using wgc::Status;
    switch (value) {
    case Status::ok: return WGC_OK;
    case Status::invalid_argument: return WGC_INVALID;
    case Status::denied: return WGC_DENIED;
    case Status::busy: return WGC_BUSY;
    case Status::unsupported: return WGC_UNSUPPORTED;
    case Status::exhausted: case Status::contended: return WGC_RESOURCE;
    case Status::timed_out: return WGC_TIMEOUT;
    case Status::cancelled: return WGC_CANCELED;
    case Status::closed: return WGC_CLOSED;
    case Status::buffer_too_small: return WGC_TOO_LARGE;
    default: return WGC_INTERNAL;
    }
}
}
extern "C" wgc_error wgc_open(const wgc_config* config, wgc_tunnel** out) {
    if (!out) return WGC_INVALID;
    return wgc::boundary::call([&] {
        std::unique_ptr<wgc::ConfigSnapshot> snapshot;
        const auto result = wgc::make_config_snapshot(config, snapshot);
        if (result != WGC_OK) return result;
        auto next = std::make_unique<wgc_tunnel>();
        const auto status = map(next->tunnel.open(std::move(snapshot)));
        if (status == WGC_OK) *out = next.release();
        return status;
    }, [&]() noexcept { *out = nullptr; });
}
extern "C" wgc_error wgc_close(wgc_tunnel* tunnel) {
    return wgc::boundary::call([&] {
        if (!tunnel) return WGC_INVALID;
        return map(tunnel->tunnel.close());
    }, []() noexcept {});
}
extern "C" void wgc_release(wgc_tunnel* tunnel) {
    // All owning destructors are nonthrowing; release never overlaps use.
    if (tunnel) (void)tunnel->tunnel.close();
    wgc_tunnel_drop(tunnel);
}
extern "C" wgc_error wgc_cancel(wgc_tunnel* tunnel) {
    return wgc::boundary::call([&] { return tunnel ? map(tunnel->tunnel.cancel()) : WGC_INVALID; }, []() noexcept {});
}
extern "C" wgc_error wgc_status(wgc_tunnel* tunnel, wgc_tunnel_status* out) {
    if (!out) return WGC_INVALID;
    struct Header { std::uint32_t size, version; } header;
    std::memcpy(&header, out, sizeof(header));
    if (header.size != sizeof(*out) || header.version != WGC_ABI_VERSION) return WGC_UNSUPPORTED;
    return wgc::boundary::call([&] {
        if (!tunnel) return WGC_INVALID;
        wgc::TunnelStatus value;
        const auto result = map(tunnel->tunnel.status(value));
        if (result != WGC_OK) return result;
        out->state = value.closed ? WGC_STATE_CLOSED : WGC_STATE_OPEN;
        out->terminal_error = value.terminal != wgc::Status::ok ? map(value.terminal) : value.cancelled ? WGC_CANCELED : WGC_OK;
        out->transmitted_bytes = value.transmitted; out->received_bytes = value.received;
        out->authenticated = value.authenticated ? 1 : 0;
        return WGC_OK;
    }, [&]() noexcept { *out = {}; out->size = header.size; out->version = header.version; });
}
