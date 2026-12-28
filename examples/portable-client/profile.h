// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_EXAMPLE_PROFILE_H
#define WGC_EXAMPLE_PROFILE_H
#include "wireguard_client.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* Fixed local-lab provisioning profile, not a production credential loader.
 * stdin: private-key hex, peer-key hex, numeric loopback peer port. No argv keys.
 * Storage is caller-owned; normal mode erases after wgc_open copies it.
 * Controlled transition tests retain it for restart, then wipe it by RAII. */
typedef struct example_profile {
    uint8_t private_key[32], peer_key[32];
    wgc_address local;
    wgc_prefix routes[2];
    wgc_endpoint resolver;
    wgc_config config;
} example_profile;

static void example_wipe(void *memory, size_t size) {
    volatile unsigned char *p = (volatile unsigned char *)memory;
    while (size--) *p++ = 0;
}
static int example_token(char *text, size_t capacity) {
    int c, valid = 1;
    size_t size = 0;
    do { c = fgetc(stdin); } while (c != EOF && isspace((unsigned char)c));
    if (c == EOF) return 0;
    do {
        if (c == 0) valid = 0;
        if (size + 1 < capacity) text[size++] = (char)c;
        else return 0;
        c = fgetc(stdin);
    } while (c != EOF && !isspace((unsigned char)c));
    text[size] = '\0';
    return valid;
}
static int example_key(uint8_t *key) {
    char text[65] = {0};
    size_t i;
    int ok = example_token(text, sizeof(text)) && strlen(text) == 64;
    for (i = 0; ok && i < 32; ++i) {
        unsigned value = 0, j;
        for (j = 0; j < 2; ++j) {
            const char c = text[i * 2 + j];
            unsigned nibble;
            if (c >= '0' && c <= '9') nibble = (unsigned)(c - '0');
            else if (c >= 'a' && c <= 'f') nibble = (unsigned)(c - 'a') + 10;
            else if (c >= 'A' && c <= 'F') nibble = (unsigned)(c - 'A') + 10;
            else { ok = 0; break; }
            value = value * 16 + nibble;
        }
        key[i] = (uint8_t)value;
    }
    example_wipe(text, sizeof(text));
    return ok;
}
static int example_load_mode(example_profile *p, int with_resolver, int require_eof) {
    unsigned port = 0;
    char port_text[6] = {0};
    size_t i;
    memset(p, 0, sizeof(*p));
    if (!example_key(p->private_key) || !example_key(p->peer_key) ||
        !example_token(port_text, sizeof(port_text))) return 0;
    /* Normal mode rejects a fourth token; controlled tests retain stdin. */
    if (require_eof) {
        int c;
        do { c = fgetc(stdin); } while (c != EOF && isspace((unsigned char)c));
        if (c != EOF || ferror(stdin)) return 0;
    }
    for (i = 0; port_text[i]; ++i) {
        if (port_text[i] < '0' || port_text[i] > '9') return 0;
        port = port * 10 + (unsigned)(port_text[i] - '0');
    }
    if (port == 0 || port > 65535) return 0;
    p->local.family = WGC_IPV4;
    p->local.octets[0] = 10; p->local.octets[1] = 77; p->local.octets[3] = 2;
    p->routes[0].address = p->local; p->routes[0].address.octets[3] = 0; p->routes[0].length = 24;
    p->routes[1].address.family = WGC_IPV4;
    p->routes[1].address.octets[0] = 198; p->routes[1].address.octets[1] = 18; p->routes[1].length = 24;
    p->resolver.address = p->local; p->resolver.address.octets[3] = 1; p->resolver.port = 53;
    p->config.size = sizeof(p->config); p->config.version = WGC_ABI_VERSION;
    p->config.private_key = p->private_key; p->config.private_key_size = 32;
    p->config.peer_key = p->peer_key; p->config.peer_key_size = 32;
    p->config.local_addresses = &p->local; p->config.local_address_count = 1;
    p->config.allowed_prefixes = p->routes; p->config.allowed_prefix_count = 2;
    p->config.peer.address.family = WGC_IPV4;
    p->config.peer.address.octets[0] = 127; p->config.peer.address.octets[3] = 1;
    p->config.peer.port = (uint16_t)port; p->config.mtu = 1420;
    p->config.resolver = with_resolver ? &p->resolver : NULL;
    return 1;
}
static inline int example_load(example_profile *p, int with_resolver) {
    return example_load_mode(p, with_resolver, 1);
}
/* Explicit inner-family selection; numeric outer bootstrap is unchanged. */
static inline void example_select_family(example_profile *p, uint32_t family) {
    if (family != WGC_IPV6) return;
    memset(&p->local, 0, sizeof(p->local));
    memset(p->routes, 0, sizeof(p->routes));
    p->local.family = WGC_IPV6;
    p->local.octets[0] = 0xfd; p->local.octets[1] = 0x77; p->local.octets[15] = 2;
    p->routes[0].address = p->local; p->routes[0].address.octets[15] = 0; p->routes[0].length = 64;
    p->resolver.address = p->local; p->resolver.address.octets[15] = 1;
    p->config.allowed_prefix_count = 1;
}
#endif
