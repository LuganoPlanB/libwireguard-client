// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_CONFIG_FIXTURE_H
#define WGC_TEST_CONFIG_FIXTURE_H
#include "wireguard_client.h"
#include <string.h>
typedef struct config_fixture {
    uint8_t private_key[32], peer_key[32], psk[32];
    wgc_address local[2];
    wgc_prefix routes[256];
    wgc_endpoint resolver;
    wgc_config config;
} config_fixture;
static inline void config_fixture_init(config_fixture *f) {
    memset(f, 0, sizeof(*f));
    memset(f->private_key, 7, 32);
    f->peer_key[0] = 9; /* synthetic backend-valid public point */
    memset(f->psk, 5, 32);
    f->local[0].family = WGC_IPV4;
    f->local[0].octets[0] = 10; f->local[0].octets[1] = 77; f->local[0].octets[3] = 2;
    f->routes[0].address = f->local[0];
    f->routes[0].address.octets[3] = 99;
    f->routes[0].length = 24;
    f->resolver.address = f->local[0]; f->resolver.address.octets[3] = 1;
    f->resolver.port = 53;
    f->config.size = sizeof(wgc_config); f->config.version = WGC_ABI_VERSION;
    f->config.private_key = f->private_key; f->config.private_key_size = 32;
    f->config.peer_key = f->peer_key; f->config.peer_key_size = 32;
    f->config.local_addresses = f->local; f->config.local_address_count = 1;
    f->config.allowed_prefixes = f->routes; f->config.allowed_prefix_count = 1;
    f->config.peer.address.family = WGC_IPV4;
    f->config.peer.address.octets[0] = 127; f->config.peer.address.octets[3] = 1;
    f->config.peer.port = 51820; f->config.resolver = &f->resolver;
    f->config.mtu = 1420;
}
static inline void config_fixture_ipv6(config_fixture *f) {
    memset(&f->local[0], 0, sizeof(f->local[0]));
    f->local[0].family = WGC_IPV6;
    f->local[0].octets[0] = 0xfd; f->local[0].octets[15] = 2;
    f->routes[0].address = f->local[0]; f->routes[0].length = 64;
    f->resolver.address = f->local[0]; f->resolver.address.octets[15] = 1;
}
#endif
