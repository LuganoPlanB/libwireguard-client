// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/policy.hpp"
#include "config.hpp"
#include "config_fixture.h"
#include "engine_bridge.h"
#include "../platform/network_guard.hpp"
#include <array>
#include <cstdio>
#include <cstring>

using namespace wgc;
namespace {
unsigned checks{};
#define CHECK(condition) do { ++checks; if (!(condition)) { \
    std::fprintf(stderr, "policy check failed line %d\n", __LINE__); return false; \
} } while (0)
Address v4(unsigned a, unsigned b = 0, unsigned c = 0, unsigned d = 0) {
    Address value;
    value.octets[0] = static_cast<std::byte>(a); value.octets[1] = static_cast<std::byte>(b);
    value.octets[2] = static_cast<std::byte>(c); value.octets[3] = static_cast<std::byte>(d);
    return value;
}
Address v6(unsigned first = 0xfd, unsigned last = 0, unsigned byte7 = 0, unsigned second = 0) {
    Address value{AddressFamily::ipv6};
    value.octets[0] = static_cast<std::byte>(first);
    value.octets[1] = static_cast<std::byte>(second);
    value.octets[7] = static_cast<std::byte>(byte7);
    value.octets[15] = static_cast<std::byte>(last);
    return value;
}
Address mapped_prefix(unsigned byte11 = 255, unsigned last = 0) {
    auto address = v6(0, last);
    address.octets[10] = std::byte{255};
    address.octets[11] = static_cast<std::byte>(byte11);
    return address;
}
wgc_address public_address(const Address& input) {
    wgc_address result{};
    result.family = input.family == AddressFamily::ipv4 ? WGC_IPV4 : WGC_IPV6;
    for (std::size_t i = 0; i < 16; ++i) result.octets[i] = std::to_integer<uint8_t>(input.octets[i]);
    return result;
}
std::unique_ptr<ConfigSnapshot> snapshot(std::span<const Prefix> prefixes) {
    config_fixture f;
    config_fixture_init(&f);
    f.local[1] = public_address(v6(0xfd, 2));
    f.config.local_address_count = 2;
    f.config.resolver = nullptr;
    if (prefixes.size() > maximum_allowed_prefixes) return {};
    f.config.allowed_prefix_count = static_cast<std::uint32_t>(prefixes.size());
    for (std::size_t i = 0; i < prefixes.size(); ++i) {
        f.routes[i].address = public_address(prefixes[i].network);
        f.routes[i].length = prefixes[i].length;
    }
    std::unique_ptr<ConfigSnapshot> out;
    if (make_config_snapshot(&f.config, out) != WGC_OK) return {};
    std::memset(&f, 0, sizeof(f)); // decisions must use the owned normalized copy
    return out;
}
struct Row { Prefix prefix; Address inside, outside; };
const std::array rows{
    Row{{v4(8, 255, 255, 255), 0}, v4(8, 8, 8, 8), v6()},
    Row{{v4(192, 255, 255, 255), 1}, v4(192, 0, 0, 1), v4(126, 0, 0, 1)},
    Row{{v4(10, 77, 0, 5), 31}, v4(10, 77, 0, 4), v4(10, 77, 0, 6)},
    Row{{v4(10, 77, 0, 4), 32}, v4(10, 77, 0, 4), v4(10, 77, 0, 5)},
    Row{{v6(0xfd, 255, 255), 0}, v6(0x20, 1), v4(8)},
    Row{{v6(0xfd, 255, 255), 1}, v6(0xfd, 1), v6(0x20, 1)},
    Row{{v6(0xfd, 255, 3), 63}, v6(0xfd, 1, 2), v6(0xfd, 1, 4)},
    Row{{v6(0xfd, 5), 127}, v6(0xfd, 4), v6(0xfd, 6)},
    Row{{v6(0xfd, 4), 128}, v6(0xfd, 4), v6(0xfd, 5)},
    Row{{v6(0xfe, 255, 255, 0xff), 9}, v6(0xfe, 1, 0, 0xc0), v6(0xfd, 1)},
    Row{{v6(0xfe, 0, 0, 0x80), 9}, v6(0xfe, 1, 0, 0xc0), v6(0xfd, 1)},
    Row{{mapped_prefix(255, 99), 0}, v6(0xfd, 1), v4(8)},
    Row{{mapped_prefix(255, 99), 1}, v6(0x20, 1), v6(0xfd, 1)},
    Row{{mapped_prefix(255, 99), 95}, mapped_prefix(254, 1), v6(0xfd, 1)},
    Row{{mapped_prefix(254), 95}, mapped_prefix(254, 1), v6(0xfd, 1)}
};
bool prefix_roundtrips() {
    struct Forms { Prefix raw, normalized; bool accepted; };
    const std::array forms{
        Forms{{v6(0xfe, 255, 255, 0xff), 9}, {v6(0xfe, 0, 0, 0x80), 9}, true},
        Forms{{v6(0xfe, 1, 0, 0xbf), 10}, {v6(0xfe, 0, 0, 0x80), 10}, false},
        Forms{{v6(0xfe, 1, 0, 0x80), 128}, {v6(0xfe, 1, 0, 0x80), 128}, false},
        Forms{{v6(0xfe, 255, 255, 0xff), 10}, {v6(0xfe, 0, 0, 0xc0), 10}, true},
        Forms{{v6(0xfe, 1, 0, 0x80), 0}, {v6(0), 0}, true},
        Forms{{mapped_prefix(255, 99), 0}, {v6(0), 0}, true},
        Forms{{mapped_prefix(255, 99), 1}, {v6(0), 1}, true},
        Forms{{mapped_prefix(255, 99), 95}, {mapped_prefix(254), 95}, true},
        Forms{{mapped_prefix(255, 99), 96}, {mapped_prefix(), 96}, false},
        Forms{{mapped_prefix(255, 99), 128}, {mapped_prefix(255, 99), 128}, false},
        Forms{{mapped_prefix(254, 99), 96}, {mapped_prefix(254), 96}, true}
    };
    for (const auto& pair : forms) {
        for (const auto& supplied : std::array{pair.raw, pair.normalized}) {
            config_fixture f;
            config_fixture_init(&f);
            config_fixture_ipv6(&f);
            f.config.resolver = nullptr;
            f.routes[0].address = public_address(supplied.network);
            f.routes[0].length = supplied.length;
            const auto expected = pair.accepted ? WGC_OK : WGC_INVALID;
            CHECK(wgc_config_validate(&f.config) == expected);
            std::unique_ptr<ConfigSnapshot> config;
            CHECK(make_config_snapshot(&f.config, config) == expected);
            CHECK(static_cast<bool>(config) == pair.accepted);
            if (!pair.accepted) continue;
            CHECK(config->view().allowed[0].network.octets == pair.normalized.network.octets);
            CHECK(config->view().allowed[0].length == pair.normalized.length);
            std::array<Prefix, 1> generated{};
            std::size_t count = 0;
            CHECK(engine_allowed_ips(config->view(), generated, count) == Status::ok && count == 1);
            CHECK(generated[0].network.octets == pair.normalized.network.octets);
            CHECK(check_destination(mapped_prefix(255, 1), config->view()) == Status::denied);
            CHECK(check_destination(v6(0xfe, 1, 0, 0x80), config->view()) == Status::denied);
        }
    }
    return true;
}
bool decisions() {
    CHECK(prefix_roundtrips());
    for (const auto& row : rows) {
        auto config = snapshot(std::span(&row.prefix, 1));
        CHECK(config);
        const auto view = config->view();
        CHECK(cidr_contains(row.prefix, row.inside));
        CHECK(!cidr_contains(row.prefix, row.outside));
        CHECK(check_destination(row.inside, view) == Status::ok);
        CHECK(check_inner_source(row.inside, view) == Status::ok);
        CHECK(check_destination(row.outside, view) == Status::denied);
        CHECK(check_inner_source(row.outside, view) == Status::denied);
        if (row.prefix.length == 9) {
            CHECK(view.allowed[0].network.octets[1] == std::byte{0x80});
            CHECK(check_destination(v6(0xfe, 1, 0, 0x80), view) == Status::denied);
        }
    }
    // Both endpoints of /31 and /127 are unicast; no subnet broadcast is
    // inferred from a routing prefix. Only the limited IPv4 broadcast is fixed.
    for (const auto& prefix : std::array{Prefix{v4(10, 77, 0, 5), 31}, Prefix{v6(0xfd, 5), 127}}) {
        auto config = snapshot(std::span(&prefix, 1));
        CHECK(config && check_destination(prefix.network, config->view()) == Status::ok);
    }
    const std::array full{Prefix{v4(0), 0}, Prefix{v6(0), 0}};
    auto config = snapshot(full);
    CHECK(config);
    const auto view = config->view();
    auto mapped = v6(0, 1); mapped.octets[10] = mapped.octets[11] = std::byte{255};
    auto scoped = v6(0xfe, 1); scoped.octets[1] = std::byte{0x80};
    auto bad_tail = v4(8); bad_tail.octets[4] = std::byte{1};
    auto bad_family = v4(8); bad_family.family = static_cast<AddressFamily>(99);
    const std::array denied{v4(0), v4(0, 1), v4(127, 2, 3, 4), v4(224, 1),
        v4(239, 1), v4(240, 1), v4(255, 255, 255, 255), v6(0), v6(0, 1),
        v6(255, 1), mapped, scoped, bad_tail, bad_family};
    for (const auto& address : denied) {
        CHECK(check_destination(address, view) == Status::denied);
        CHECK(check_inner_source(address, view) == Status::denied);
        CHECK(check_local_source(address, view) == Status::denied);
    }
    CHECK(check_local_source(v4(10, 77, 0, 2), view) == Status::ok);
    CHECK(check_local_source(v4(10, 77, 0, 3), view) == Status::denied);
    CHECK(check_local_source(v6(0xfd, 2), view) == Status::ok);
    CHECK(check_local_source(v6(0xfd, 3), view) == Status::denied);
    auto disabled = view; disabled.local_addresses = view.local_addresses.first(1);
    disabled.allowed = view.allowed.first(1);
    CHECK(check_destination(v6(0xfd, 4), disabled) == Status::denied);
    disabled.local_addresses = view.local_addresses.last(1);
    disabled.allowed = view.allowed.last(1);
    CHECK(check_destination(v4(8), disabled) == Status::denied);
    disabled.local_addresses = {}; // an allowed /0 cannot supply a local source
    CHECK(check_destination(v4(8), disabled) == Status::denied);
    auto empty = view; empty.allowed = {};
    CHECK(check_destination(v4(8), empty) == Status::denied);
    auto invalid = full; invalid[0].length = 33;
    auto invalid_view = view; invalid_view.allowed = invalid;
    CHECK(check_destination(v4(8), invalid_view) == Status::denied);
    invalid[0] = {bad_tail, 0};
    CHECK(check_destination(v4(8), invalid_view) == Status::denied);
    invalid[0] = {v4(8, 1), 8}; // internal callers cannot inject unnormalized routes
    CHECK(check_destination(v4(8), invalid_view) == Status::denied);
    Prefix excessive{v6(), 129};
    CHECK(!cidr_contains(excessive, v6()));

    config_fixture f;
    config_fixture_init(&f);
    f.resolver.address.octets[1] = 78;
    std::unique_ptr<ConfigSnapshot> resolver_config;
    CHECK(make_config_snapshot(&f.config, resolver_config) == WGC_DENIED && !resolver_config);
    CHECK(wgc_config_validate(&f.config) == WGC_DENIED);
    config_fixture_ipv6(&f);
    f.resolver.address.octets[7] = 1;
    CHECK(make_config_snapshot(&f.config, resolver_config) == WGC_DENIED && !resolver_config);
    f.resolver.address.octets[7] = 0;
    CHECK(make_config_snapshot(&f.config, resolver_config) == WGC_OK);
    CHECK(check_destination(resolver_config->view().dns_servers[0].address, resolver_config->view()) == Status::ok);
    return true;
}

policy_engine_address engine_address(const Address& address) {
    policy_engine_address out{};
    out.family = address.family == AddressFamily::ipv4 ? uint8_t{4} : uint8_t{6};
    for (std::size_t i = 0; i < 16; ++i) out.bytes[i] = std::to_integer<uint8_t>(address.octets[i]);
    return out;
}
bool compare_engine(std::span<const Prefix> input, std::span<const Address> probes) {
    auto config = snapshot(input);
    CHECK(config);
    const auto view = config->view();
    std::array<Prefix, maximum_allowed_prefixes> generated{};
    std::size_t count = 999;
    CHECK(engine_allowed_ips(view, generated, count) == Status::ok && count == input.size());
    std::array<policy_engine_prefix, maximum_allowed_prefixes> engine{};
    for (std::size_t i = 0; i < count; ++i) {
        CHECK(generated[i].length == view.allowed[i].length);
        CHECK(generated[i].network.family == view.allowed[i].network.family);
        CHECK(generated[i].network.octets == view.allowed[i].network.octets);
        engine[i] = {engine_address(generated[i].network), generated[i].length};
    }
    std::array<policy_engine_address, 512> addresses{};
    std::array<uint8_t, 512> results{};
    CHECK(probes.size() <= addresses.size());
    for (std::size_t i = 0; i < probes.size(); ++i) addresses[i] = engine_address(probes[i]);
    CHECK(policy_engine_compare(engine.data(), count, addresses.data(), probes.size(), results.data()) == 0);
    for (std::size_t i = 0; i < probes.size(); ++i) {
        CHECK(inner_unicast(probes[i]));
        CHECK((check_destination(probes[i], view) == Status::ok) == (results[i] != 0));
        CHECK((check_inner_source(probes[i], view) == Status::ok) == (results[i] != 0));
    }
    return true;
}
bool engine_tests() {
    for (const auto& row : rows) {
        const std::array probes{row.inside, row.outside};
        CHECK(compare_engine(std::span(&row.prefix, 1), probes));
    }
    const std::array overlap{Prefix{v4(10, 77, 0, 99), 24}, Prefix{v4(10, 77, 0, 5), 31},
        Prefix{v4(10, 77, 0, 4), 32}, Prefix{v4(10, 77, 0, 99), 24},
        Prefix{v6(0xfd, 99), 63}, Prefix{v6(0xfd, 5), 127}, Prefix{v6(0xfd, 4), 128}};
    std::array<Address, 512> probes{};
    for (unsigned i = 0; i < 256; ++i) {
        probes[i] = v4(10, 77, 0, i);
        probes[256 + i] = v6(0xfd, i);
    }
    CHECK(compare_engine(overlap, probes));
    const std::array adjacent{v4(10, 76, 255, 255), v4(10, 78), v6(0xfc, 255), v6(0xfe, 1)};
    CHECK(compare_engine(overlap, adjacent));

    auto config = snapshot(overlap);
    CHECK(config);
    std::array<Prefix, maximum_allowed_prefixes> output{};
    output[0] = {v4(8), 32};
    std::size_t count = 42;
    CHECK(engine_allowed_ips(config->view(), std::span(output).first(1), count) == Status::buffer_too_small);
    CHECK(count == 0 && output[0].network.octets == v4(8).octets);
    auto empty = config->view(); empty.allowed = {};
    CHECK(engine_allowed_ips(empty, output, count) == Status::denied && count == 0);
    CHECK(output[0].network.octets == v4(8).octets);
    auto disabled = config->view(); disabled.local_addresses = {};
    CHECK(engine_allowed_ips(disabled, output, count) == Status::denied && count == 0);
    return true;
}
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    bool passed = false;
    if (std::strcmp(argv[1], "decisions") == 0) passed = decisions();
    else if (std::strcmp(argv[1], "engine-allowedips") == 0) passed = engine_tests();
    else return 2;
    if (!passed) return 1;
    std::printf("policy %s: %u checks passed\n", argv[1], checks);
    return network_attempts() == 0 ? 0 : 1;
}
