// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network.hpp"
#include "profile.h"
#include <array>
#include <cstdio>
#include <type_traits>
#include <utility>

using namespace portable_client;
static_assert(!std::is_copy_constructible_v<Network> && std::is_nothrow_move_constructible_v<Network>);
static_assert(!std::is_copy_constructible_v<Tunnel> && !std::is_copy_constructible_v<Stream> && !std::is_copy_constructible_v<Datagram>);
static_assert(std::is_nothrow_destructible_v<Network> && std::is_nothrow_destructible_v<Tunnel>);
static_assert(std::is_nothrow_invocable_v<TunnelRelease, wgc_tunnel*>);
static_assert(std::is_nothrow_invocable_v<StreamRelease, wgc_stream*>);
static_assert(std::is_nothrow_invocable_v<DatagramRelease, wgc_datagram*>);
namespace {
wgc_error early(const wgc_config& config) {
    Network network;
    const auto result = network.start(config);
    if (result != WGC_OK) return result;
    Stream failed;
    // Error returns before explicit stop; the owning destructor frees the slot.
    return network.connect("203.0.113.8", WGC_IPV4, 7007, 0, failed);
}
}
int main() {
    example_profile profile{};
    struct Wipe { example_profile& p; ~Wipe() { example_wipe(&p, sizeof(p)); } } wipe{profile};
    if (!example_load(&profile, 1)) { example_wipe(&profile, sizeof(profile)); return 1; }
    if (early(profile.config) != WGC_DENIED) return 1;
    Network first;
    if (first.start(profile.config) != WGC_OK) return 2;
    Network moved(std::move(first));
    Stream stream;
    if (first.connect("lab.example.", WGC_IPV4, 7007, 0, stream) != WGC_CLOSED || stream) return 3;
    if (moved.connect("198.18.0.9", WGC_IPV4, 7007, UINT64_C(10000000000), stream) != WGC_OK) return 4;
    Stream next(std::move(stream));
    if (stream || !next) return 5;
    Stream assigned;
    assigned = std::move(next);
    if (next || !assigned) return 6;
    // Keep an owned flow after parent close; it must remain safe to destroy.
    Network destination;
    destination = std::move(moved);
    if (moved.connect("lab.example.", WGC_IPV4, 7007, 0, next) != WGC_CLOSED) return 7;
    const std::uint8_t payload = 0x16;
    std::uint8_t response = 0;
    std::size_t count = 0;
    if (wgc_write(assigned.get(), &payload, 1, &count, UINT64_C(3000000000)) != WGC_OK || count != 1) return 8;
    if (wgc_read(assigned.get(), &response, 1, &count, UINT64_C(3000000000)) != WGC_OK || count != 1 || response != payload) return 9;
    const auto closed = destination.stop();
    if (closed != WGC_OK && closed != WGC_CANCELED) return 10;
    if (wgc_read(assigned.get(), &response, 1, &count, 0) != WGC_CLOSED) return 11;
    assigned.reset();
    if (destination.stop() != WGC_OK || first.stop() != WGC_OK || moved.stop() != WGC_OK) return 12;
    wgc_tunnel* raw_tunnel = nullptr;
    if (wgc_open(&profile.config, &raw_tunnel) != WGC_OK) return 13;
    Tunnel tunnel(raw_tunnel), parent(std::move(tunnel));
    if (tunnel || !parent) return 14;
    const wgc_endpoint endpoint{{WGC_IPV4, {10, 77, 0, 1}}, 7007, 0};
    wgc_datagram* raw_flow = nullptr;
    if (wgc_udp_open(parent.get(), &endpoint, &raw_flow) != WGC_OK) return 15;
    Datagram flow(raw_flow), moved_flow(std::move(flow)), assigned_flow;
    if (flow || !moved_flow) return 16;
    assigned_flow = std::move(moved_flow);
    if (moved_flow || !assigned_flow) return 17;
    parent.reset();
    if (wgc_udp_send(assigned_flow.get(), &payload, 1, 0) != WGC_CLOSED) return 18;
    assigned_flow.reset();
    std::puts("PASS ownership early-return move-construction move-assignment closed-parent");
    return 0;
}
