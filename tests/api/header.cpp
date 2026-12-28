// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "wireguard_client.h"
#include <type_traits>

static_assert(std::is_standard_layout_v<wgc_address>);
static_assert(std::is_standard_layout_v<wgc_config>);
static_assert(std::is_trivially_copyable_v<wgc_tunnel_status>);
static_assert(sizeof(wgc_address) == 20 && sizeof(wgc_endpoint) == 24);
static_assert(WGC_OK == 0 && WGC_INVALID == 1 && WGC_BUSY == 2 && WGC_DENIED == 3);
static_assert(WGC_UNSUPPORTED == 4 && WGC_TIMEOUT == 5 && WGC_CANCELED == 6);
static_assert(WGC_CLOSED == 7 && WGC_RESET == 8 && WGC_DNS == 9);
static_assert(WGC_TOO_LARGE == 10 && WGC_RESOURCE == 11 && WGC_INTERNAL == 12);
static_assert(std::is_same_v<decltype(&wgc_resolve), wgc_error (*)(wgc_tunnel*, const char*, size_t,
    uint32_t, wgc_address*, size_t, size_t*, uint64_t)>);
static_assert(std::is_same_v<decltype(&wgc_dial_hostname), wgc_error (*)(wgc_tunnel*, const char*, size_t,
    uint32_t, uint16_t, uint64_t, wgc_stream**)>);
static_assert(std::is_same_v<decltype(&wgc_stream_server_name), wgc_error (*)(const wgc_stream*, const char**, size_t*)>);
int main() {
    const char *name = nullptr;
    return wgc_error_name(WGC_OK, &name) == WGC_OK && name != nullptr ? 0 : 1;
}
