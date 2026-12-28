// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include <ctype.h>
#include <stdio.h>
#include <string.h>

/* Fixed local-lab provisioning profile, not a production credential loader.
 * stdin: private-key hex, peer-key hex, numeric loopback peer port. No argv keys.
 * All storage is caller-owned; erase immediately after wgc_open copies it. */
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
        else valid = 0;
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
static int example_load(example_profile *p, int with_resolver) {
    unsigned port = 0;
    char port_text[6] = {0};
    size_t i;
    memset(p, 0, sizeof(*p));
    if (!example_key(p->private_key) || !example_key(p->peer_key) ||
        !example_token(port_text, sizeof(port_text))) return 0;
    /* Reject a fourth token even if it is itself too long. */
    {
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

int main(int argc, char **argv) {
    example_profile profile;
    wgc_tunnel *tunnel = NULL;
    wgc_stream *stream = NULL;
    wgc_datagram *flow = NULL;
    const uint64_t timeout = UINT64_C(10000000000);
    const wgc_endpoint udp = {{WGC_IPV4, {10, 77, 0, 1}}, 7007, 0};
    wgc_endpoint source;
    uint8_t request[4096], response[4096];
    size_t at, count = 0;
    wgc_error result, cleanup;
    (void)argv;
    if (argc != 1) { fputs("portable-c17 input-error=arguments\n", stderr); return 1; }
    if (!example_load(&profile, 1)) {
        example_wipe(&profile, sizeof(profile));
        fputs("portable-c17 input-error=stdin\n", stderr);
        return 1;
    }
    result = wgc_open(&profile.config, &tunnel);
    example_wipe(profile.private_key, sizeof(profile.private_key));
    example_wipe(profile.peer_key, sizeof(profile.peer_key));
    if (result != WGC_OK) goto done;
    result = wgc_dial_hostname(tunnel, "lab.example.", strlen("lab.example."), WGC_IPV4, 7007, timeout, &stream);
    if (result != WGC_OK) goto done;
    for (at = 0; at < sizeof(request); ++at) request[at] = (uint8_t)(at * 37 + 17);
    at = 0;
    while (at < sizeof(request)) {
        result = wgc_write(stream, request + at, sizeof(request) - at, &count, timeout);
        if (result != WGC_OK) goto done;
        if (!count) { result = WGC_INTERNAL; goto done; }
        at += count;
    }
    result = wgc_shutdown_write(stream, timeout);
    if (result != WGC_OK) goto done;
    at = 0;
    while (at < sizeof(response)) {
        result = wgc_read(stream, response + at, sizeof(response) - at, &count, timeout);
        if (result != WGC_OK) goto done;
        if (!count) { result = WGC_INTERNAL; goto done; }
        at += count;
    }
    if (memcmp(request, response, sizeof(request))) { result = WGC_INTERNAL; goto done; }
    result = wgc_udp_open(tunnel, &udp, &flow);
    if (result != WGC_OK) goto done;
    result = wgc_udp_send(flow, request, 32, timeout);
    if (result != WGC_OK) goto done;
    result = wgc_udp_recv(flow, response, sizeof(response), &count, &source, timeout);
    if (result == WGC_OK && (count != 32 || memcmp(request, response, 32))) result = WGC_INTERNAL;
done:
    /* Synchronous work has settled before cancellation/release, on every exit. */
    if (flow) { (void)wgc_udp_cancel(flow); wgc_udp_release(flow); }
    if (stream) { (void)wgc_stream_cancel(stream); wgc_stream_release(stream); }
    if (tunnel) {
        (void)wgc_cancel(tunnel);
        cleanup = wgc_close(tunnel);
        if (result == WGC_OK) result = cleanup;
        wgc_release(tunnel);
    }
    printf("portable-c17 result=%d\n", result);
    return result == WGC_OK ? 0 : 1;
}
