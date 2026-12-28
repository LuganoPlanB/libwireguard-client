// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "config.hpp"
#include "config_fixture.h"
#include "config_control.h"
#include <cstdio>
#include <cstring>
#include <type_traits>

static_assert(!std::is_copy_constructible_v<wgc::ConfigSnapshot>);
static_assert(!std::is_move_constructible_v<wgc::ConfigSnapshot>);
static_assert(std::is_nothrow_destructible_v<wgc::ConfigSnapshot>);
#define CHECK(condition) do { if (!(condition)) { \
    std::fprintf(stderr, "snapshot check failed line %d\n", __LINE__); return 1; \
} } while (0)
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    config_fixture f;
    config_fixture_init(&f);
    if (std::strcmp(argv[1], "ownership") == 0) {
        f.config.preshared_key = f.psk; f.config.preshared_key_size = 32;
        f.config.keepalive_seconds = 33;
        f.local[1].family = WGC_IPV6; f.local[1].octets[0] = 0xfd;
        f.local[1].octets[8] = 255; f.local[1].octets[15] = 3;
        f.routes[1].address = f.local[1]; f.routes[1].length = 65;
        f.config.local_address_count = 2; f.config.allowed_prefix_count = 2;
        config_observe_begin(-1, 0);
        std::unique_ptr<wgc::ConfigSnapshot> snapshot;
        CHECK(wgc::make_config_snapshot(&f.config, snapshot) == WGC_OK && snapshot);
        CHECK(f.private_key[0] == 7 && f.peer_key[0] == 9 && f.psk[0] == 5);
        std::memset(&f, 0, sizeof(f)); // caller can immediately reuse every input
        const auto view = snapshot->view();
        CHECK(view.private_key.size() == 32 && view.private_key[0] == std::byte{7});
        CHECK(view.peer_key[0] == std::byte{9} && view.preshared_key[0] == std::byte{5});
        CHECK(view.peer.port == 51820 && view.peer.address.octets[0] == std::byte{127});
        CHECK(view.local_addresses.size() == 2 && view.local_addresses[1].octets[15] == std::byte{3});
        CHECK(view.allowed.size() == 2 && view.allowed[0].network.octets[3] == std::byte{0});
        CHECK(view.allowed[1].network.octets[8] == std::byte{128} && view.allowed[1].network.octets[15] == std::byte{0});
        CHECK(view.dns_servers.size() == 1 && view.dns_servers[0].port == 53);
        CHECK(view.mtu == 1420 && view.keepalive_seconds == 33);
        CHECK(view.queue_packet_limit == 256 && view.queue_byte_limit == 1024 * 1024);
        snapshot.reset();
        config_observe_end();
        CHECK(config_allocations() == 1 && config_wipes96() == 3 && config_wipes32() == 1);
    } else if (std::strcmp(argv[1], "allocation") == 0) {
        for (int kind = 1; kind <= 2; ++kind) {
            config_observe_begin(1, kind);
            std::unique_ptr<wgc::ConfigSnapshot> snapshot;
            CHECK(wgc::make_config_snapshot(&f.config, snapshot) == (kind == 1 ? WGC_RESOURCE : WGC_INTERNAL));
            CHECK(!snapshot && config_allocations() == 1);
            CHECK(config_wipes96() == 1 && config_wipes32() == 1);
            config_observe_end();
            CHECK(config_host_attempts() == 0 && config_wipe_failures() == 0);
            config_observe_begin(1, kind);
            CHECK(wgc_config_validate(&f.config) == (kind == 1 ? WGC_RESOURCE : WGC_INTERNAL));
            config_observe_end();
            CHECK(config_allocations() == 1 && config_wipes96() == 1 && config_wipes32() == 1);
            CHECK(config_host_attempts() == 0 && config_wipe_failures() == 0);
        }
    } else if (std::strcmp(argv[1], "replacement") == 0) {
        config_observe_begin(-1, 0);
        std::unique_ptr<wgc::ConfigSnapshot> snapshot;
        CHECK(wgc::make_config_snapshot(&f.config, snapshot) == WGC_OK && snapshot);
        f.config.size = 0;
        CHECK(wgc::make_config_snapshot(&f.config, snapshot) == WGC_UNSUPPORTED && !snapshot);
        config_observe_end();
        CHECK(config_allocations() == 1 && config_wipes96() == 3 && config_wipes32() == 1);
    } else return 2;
    CHECK(config_host_attempts() == 0 && config_wipe_failures() == 0);
    return 0;
}
