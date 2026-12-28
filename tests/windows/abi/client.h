// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_WINDOWS_ABI_CLIENT_H
#define WGC_WINDOWS_ABI_CLIENT_H
#include "contract.h"
#include <stdio.h>
#include <string.h>

static int wgc_abi_run(void)
{
    const uint8_t bytes[] = {11, 22, 33}; // Synthetic layout sentinels, not keys.
    wgc_address local;
    wgc_prefix prefix;
    wgc_endpoint resolver;
    wgc_config config;
    wgc_tunnel_status status;
    memset(&local, 0, sizeof(local)); memset(&prefix, 0, sizeof(prefix));
    memset(&resolver, 0, sizeof(resolver)); memset(&config, 0, sizeof(config));
    memset(&status, 0, sizeof(status));
    local.family = WGC_IPV4; prefix.address = local; prefix.length = 24; resolver.port = 53;
    config.size = (uint32_t)sizeof(config); config.version = WGC_ABI_VERSION;
    config.private_key = bytes; config.private_key_size = 1;
    config.peer_key = bytes + 1; config.peer_key_size = 1;
    config.preshared_key = bytes + 2; config.preshared_key_size = 1;
    config.local_addresses = &local; config.local_address_count = 1;
    config.allowed_prefixes = &prefix; config.allowed_prefix_count = 1;
    config.peer.address.family = WGC_IPV6; config.peer.port = 51820;
    config.resolver = &resolver; config.mtu = 1408; config.keepalive_seconds = 25;
    status.size = (uint32_t)sizeof(status); status.version = WGC_ABI_VERSION;
    if (wgc_abi_exchange(&config, &status) != WGC_OK || status.state != WGC_STATE_OPEN ||
        status.terminal_error != WGC_OK || status.transmitted_bytes != UINT64_C(0x100000002) ||
        status.received_bytes != UINT64_C(0x200000003) || status.authenticated != 1 || status.reserved != 0) return 1;
    if (wgc_abi_exchange(NULL, &status) != WGC_INVALID) return 2;
    puts("WGC_ABI: LLP64 layout, C linkage, C++20 allocation and static CRT client passed");
    return 0;
}
#endif
