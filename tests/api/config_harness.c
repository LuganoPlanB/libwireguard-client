// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "config_fixture.h"
#include "config_control.h"
#include <stdio.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "config check failed case %d line %d\n", test, __LINE__); return 1; \
} } while (0)
static int hook_calls;
static void synthetic_hook(void) { ++hook_calls; }
int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "guard") == 0) return config_host_control();
    if (argc == 2 && strcmp(argv[1], "allocation") == 0) {
        for (int test = 1; test <= 2; ++test) {
            config_fixture f;
            config_fixture_init(&f);
            config_observe_begin(1, test);
            const wgc_error result = wgc_config_validate(&f.config);
            config_observe_end();
            CHECK(result == (test == 1 ? WGC_RESOURCE : WGC_INTERNAL));
            CHECK(config_allocations() == 1 && config_wipes96() == 1 && config_wipes32() == 1);
            CHECK(config_host_attempts() == 0 && config_wipe_failures() == 0);
        }
        return 0;
    }
    if (argc != 1) return 2;
    for (int test = 0; test < 92; ++test) {
        config_fixture f;
        config_fixture_init(&f);
        wgc_error expected = WGC_INVALID;
        const wgc_config *input = &f.config;
        _Alignas(wgc_config) uint32_t short_header[2] = {8, WGC_ABI_VERSION};
        struct extended_config { wgc_config config; void (*hook)(void); } extension;
        switch (test) {
        case 0: expected = WGC_OK; break;
        case 1: input = NULL; break;
        case 2: f.config.size = 0; expected = WGC_UNSUPPORTED; break;
        case 3: --f.config.size; expected = WGC_UNSUPPORTED; break;
        case 4: ++f.config.size; expected = WGC_UNSUPPORTED; break;
        case 5: f.config.version = 0; expected = WGC_UNSUPPORTED; break;
        case 6: ++f.config.version; expected = WGC_UNSUPPORTED; break;
        case 7: f.config.private_key = NULL; break;
        case 8: f.config.private_key_size = 0; break;
        case 9: f.config.private_key_size = 31; break;
        case 10: f.config.private_key_size = 33; break;
        case 11: f.config.private_key_size = UINT32_MAX; break;
        case 12: f.config.peer_key = NULL; break;
        case 13: f.config.peer_key_size = 31; break;
        case 14: f.config.peer_key_size = 33; break;
        case 15: f.config.peer_key_size = UINT32_MAX; break;
        case 16: f.config.preshared_key_size = 32; break;
        case 17: f.config.preshared_key = f.psk; break;
        case 18: f.config.preshared_key = f.psk; f.config.preshared_key_size = 31; break;
        case 19: f.config.preshared_key = f.psk; f.config.preshared_key_size = 33; break;
        case 20: f.config.preshared_key = f.psk; f.config.preshared_key_size = 32; expected = WGC_OK; break;
        case 21: memset(f.private_key, 0, 32); break;
        case 22: memset(f.peer_key, 0, 32); break;
        case 23: memset(f.psk, 0, 32); f.config.preshared_key = f.psk; f.config.preshared_key_size = 32; break;
        case 24: memset(f.peer_key, 0, 32); f.peer_key[0] = 1; break;
        case 25: f.config.local_address_count = 0; break;
        case 26: f.config.local_address_count = 3; break;
        case 27: f.config.local_address_count = UINT32_MAX; break;
        case 28: f.config.local_addresses = NULL; break;
        case 29: f.local[1] = f.local[0]; f.config.local_address_count = 2; break;
        case 30: f.local[0].family = 2; break; /* native family is not API family */
        case 31: f.local[0].family = 10; break;
        case 32: f.local[0].octets[4] = 1; break;
        case 33: memset(f.local[0].octets, 0, 16); break;
        case 34: f.local[0].octets[0] = 127; break;
        case 35: f.local[0].octets[0] = 224; break;
        case 36: memset(f.local[0].octets, 255, 4); break;
        case 37: f.config.peer.port = 0; break;
        case 38: f.config.peer.reserved = 1; break;
        case 39: f.config.peer.address.family = 0; break;
        case 40: memcpy(f.config.peer.address.octets, "vpn.example.com", 15); break;
        case 41: f.config.peer.address.family = WGC_IPV6; f.config.peer.address.octets[0] = 0xfe; f.config.peer.address.octets[1] = 0x80; break;
        case 42: f.config.mtu = 575; break;
        case 43: f.config.mtu = 576; expected = WGC_OK; break;
        case 44: f.config.mtu = 1421; break;
        case 45: f.config.mtu = 0; break;
        case 46: config_fixture_ipv6(&f); f.config.mtu = 1280; expected = WGC_OK; break;
        case 47: config_fixture_ipv6(&f); f.config.mtu = 1279; break;
        case 48: config_fixture_ipv6(&f); f.routes[0].length = 129; break;
        case 49: f.routes[0].length = 33; break;
        case 50: f.routes[0].address.family = WGC_IPV6; break;
        case 51: f.config.allowed_prefix_count = 0; break;
        case 52: f.config.allowed_prefix_count = 257; break;
        case 53: f.config.allowed_prefix_count = UINT32_MAX; break;
        case 54: f.config.allowed_prefixes = NULL; break;
        case 55: f.routes[0].address.octets[4] = 1; break;
        case 56: f.config.keepalive_seconds = 65535; expected = WGC_OK; break;
        case 57: f.config.keepalive_seconds = 65536; break;
        case 58: f.config.keepalive_seconds = UINT32_MAX; break;
        case 59: f.resolver.port = 0; break;
        case 60: f.resolver.address.family = WGC_IPV6; break;
        case 61: f.resolver.address.octets[0] = 127; break;
        case 62: memset(f.resolver.address.octets, 0, 16); break;
        case 63: f.resolver.reserved = 1; break;
        case 64: f.config.resolver = NULL; expected = WGC_OK; break;
        case 65: f.config.allowed_prefix_count = 256; for (int i = 1; i < 256; ++i) f.routes[i] = f.routes[0]; expected = WGC_OK; break;
        case 66: config_fixture_ipv6(&f); memset(f.local[0].octets, 0, 16); f.local[0].octets[10] = 255; f.local[0].octets[11] = 255; break;
        case 67: f.routes[0].length = 0; expected = WGC_OK; break;
        case 68: f.routes[0].length = 32; expected = WGC_DENIED; break;
        case 69: f.config.peer.address.octets[0] = 224; break;
        case 70: input = (const wgc_config *)short_header; expected = WGC_UNSUPPORTED; break;
        case 71: extension.config = f.config; extension.config.size = sizeof(extension); extension.hook = synthetic_hook; input = &extension.config; expected = WGC_UNSUPPORTED; break;
        case 72: f.config.peer_key_size = 0; break;
        case 73: f.config.preshared_key = f.psk; f.config.preshared_key_size = UINT32_MAX; break;
        case 74: f.config.preshared_key_size = UINT32_MAX; break;
        case 75: config_fixture_ipv6(&f); memset(f.local[0].octets, 0, 16); break;
        case 76: config_fixture_ipv6(&f); memset(f.local[0].octets, 0, 16); f.local[0].octets[15] = 1; break;
        case 77: config_fixture_ipv6(&f); f.local[0].octets[0] = 255; break;
        case 78: config_fixture_ipv6(&f); f.resolver.address.octets[0] = 0xfe; f.resolver.address.octets[1] = 0x80; break;
        case 79: f.resolver.address.octets[4] = 1; break;
        case 80: memset(f.config.peer.address.octets, 0, 16); break;
        case 81: f.config.peer.address.family = WGC_IPV6; memset(f.config.peer.address.octets, 0, 16); break;
        case 82: f.config.peer.address.family = WGC_IPV6; f.config.peer.address.octets[0] = 255; break;
        case 83: config_fixture_ipv6(&f); f.routes[0].length = 0; expected = WGC_OK; break;
        case 84: config_fixture_ipv6(&f); f.routes[0].length = 128; expected = WGC_DENIED; break;
        case 85: f.local[1] = f.local[0]; config_fixture_ipv6(&f); f.routes[1].address = f.local[1]; f.routes[1].length = 32; f.config.local_address_count = 2; f.config.allowed_prefix_count = 2; expected = WGC_OK; break;
        case 86: f.routes[0].length = UINT32_MAX; break;
        case 87: f.config.mtu = UINT32_MAX; break;
        case 88: f.routes[0].address.family = 0; break;
        case 89: f.config.peer.port = 65535; expected = WGC_OK; break;
        case 90: f.resolver.port = 65535; expected = WGC_OK; break;
        case 91: config_fixture_ipv6(&f); f.routes[0].address.octets[0] = 0xfe; f.routes[0].address.octets[1] = 0x80; break;
        }
        config_observe_begin(-1, 0);
        const wgc_error result = wgc_config_validate(input);
        config_observe_end();
        CHECK(result == expected);
        CHECK(config_host_attempts() == 0 && config_wipe_failures() == 0);
        CHECK(hook_calls == 0);
        CHECK(config_allocations() <= 1);
        if (expected == WGC_OK) {
            CHECK(config_allocations() == 1 && config_wipes96() == 3 && config_wipes32() == 1);
        }
        if (test >= 21 && test <= 24) CHECK(config_wipes96() == 1);
    }
    return 0;
}
