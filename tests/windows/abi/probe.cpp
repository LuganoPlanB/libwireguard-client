// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "contract.h"
#include <span>
#include <vector>

extern "C" wgc_error __cdecl wgc_abi_exchange(const wgc_config *config, wgc_tunnel_status *status)
{
    try {
        if (!config || !status || config->size != sizeof(wgc_config) || config->version != WGC_ABI_VERSION ||
            !config->private_key || *config->private_key != 11 || config->private_key_size != 1 ||
            !config->peer_key || *config->peer_key != 22 || config->peer_key_size != 1 ||
            !config->preshared_key || *config->preshared_key != 33 || config->preshared_key_size != 1 ||
            !config->local_addresses || config->local_address_count != 1 || config->local_addresses[0].family != WGC_IPV4 ||
            !config->allowed_prefixes || config->allowed_prefix_count != 1 || config->allowed_prefixes[0].length != 24 ||
            config->peer.address.family != WGC_IPV6 || config->peer.port != 51820 || config->peer.reserved != 0 ||
            !config->resolver || config->resolver->port != 53 || config->mtu != 1408 || config->keepalive_seconds != 25 ||
            status->size != sizeof(wgc_tunnel_status) || status->version != WGC_ABI_VERSION) return WGC_INVALID;
        // Force real C++ allocation and exception runtime linkage. No crypto,
        // production API, socket or platform backend is used by this probe.
        std::vector<uint64_t> values{UINT64_C(0x100000002), UINT64_C(0x200000003)};
        std::span<const uint64_t> view(values);
        status->state = WGC_STATE_OPEN;
        status->terminal_error = WGC_OK;
        status->transmitted_bytes = view[0];
        status->received_bytes = view[1];
        status->authenticated = 1;
        status->reserved = 0;
        return WGC_OK;
    } catch (...) {
        return WGC_INTERNAL;
    }
}
