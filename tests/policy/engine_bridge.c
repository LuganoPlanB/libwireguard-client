// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "vendor_prefix.h"
#include "engine_bridge.h"
#include "peer/wg_allowedips.h"
#if defined(WGC_WINDOWS_CONTRACT_TEST)
#include <winsock2.h>
#else
#include <sys/socket.h>
#endif

/* Test-only opaque identity. The locked trie stores it without dereferencing. */
struct wg_peer { unsigned token; };
int policy_engine_compare(const policy_engine_prefix *prefixes, size_t count,
                          const policy_engine_address *addresses, size_t address_count,
                          uint8_t *results) {
    wg_allowedips_t table;
    struct wg_peer peer = {1};
    if (wg_allowedips_init(&table) != WG_OK) return 1;
    for (size_t i = 0; i < count; ++i) {
        int family = prefixes[i].network.family == 4 ? AF_INET : AF_INET6;
        if (wg_allowedips_insert(&table, prefixes[i].network.bytes, prefixes[i].length,
                                family, &peer) != WG_OK) {
            wg_allowedips_destroy(&table);
            return 2;
        }
    }
    for (size_t i = 0; i < address_count; ++i) {
        int family = addresses[i].family == 4 ? AF_INET : AF_INET6;
        results[i] = wg_allowedips_lookup(&table, addresses[i].bytes, family) == &peer;
    }
    wg_allowedips_destroy(&table);
    return 0;
}
