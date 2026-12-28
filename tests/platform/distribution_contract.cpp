// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/runtime.hpp"
#include "internal/policy.hpp"
#include <array>
#include <cstdio>

// This translation unit is compiled once and linked to each backend.
// No native headers, fake controls or backend selection macros are present.
int main() {
    using namespace wgc;
    using namespace wgc::platform;
    Clock clock;
    Cancellation cancel;
    Event event;
    Deadline now;
    if (clock.initialize() != Status::ok || cancel.initialize() != Status::ok ||
        event.initialize() != Status::ok || clock.now(now) != Status::ok)
        return 1;
    if (event.wait(now, cancel) != Status::timed_out) return 2;
    cancel.request();
    if (event.signal() != Status::ok || event.wait(now, cancel) != Status::cancelled) return 3;
    Address local{};
    local.octets[0] = std::byte{10}; local.octets[1] = std::byte{77}; local.octets[3] = std::byte{2};
    Address network = local; network.octets[3] = std::byte{0};
    const std::array locals{local};
    const std::array allowed{Prefix{network, 24}};
    ConfigView config{}; config.local_addresses = locals; config.allowed = allowed;
    Address remote = local; remote.octets[3] = std::byte{1};
    if (check_destination(remote, config) != Status::ok) return 4;
    remote.octets[1] = std::byte{78};
    if (check_destination(remote, config) != Status::denied) return 5;
    remote.family = AddressFamily::ipv6; remote.octets = {}; remote.octets[0] = std::byte{0xfd}; remote.octets[15] = std::byte{1};
    if (check_destination(remote, config) != Status::denied) return 6;
    config.allowed = {};
    if (check_destination(local, config) != Status::denied) return 7;
    std::puts("PASS identical common objects: deadline cancellation excluded-family empty-routes");
    return 0;
}
