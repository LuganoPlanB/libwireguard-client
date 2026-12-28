// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "packet_validation.hpp"
#include "config.hpp"
#include "config_fixture.h"
#include "../platform/network_guard.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <vector>

using namespace wgc;
namespace {
using Bytes = std::vector<std::byte>;
constexpr auto tx = PacketDirection::transmit;
constexpr auto rx = PacketDirection::receive_authenticated;
unsigned checks{};
#define CHECK(condition) do { ++checks; if (!(condition)) { \
    std::fprintf(stderr, "packet policy check failed line %d\n", __LINE__); return false; \
} } while (0)
Address address(bool ipv6, bool remote) {
    Address value;
    if (ipv6) { value.family = AddressFamily::ipv6; value.octets[0] = std::byte{0xfd}; }
    else { value.octets[0] = std::byte{10}; value.octets[1] = std::byte{77}; }
    value.octets[ipv6 ? 15 : 3] = remote ? std::byte{1} : std::byte{2};
    return value;
}
std::unique_ptr<ConfigSnapshot> configuration() {
    config_fixture f;
    config_fixture_init(&f);
    f.local[1].family = WGC_IPV6; f.local[1].octets[0] = 0xfd; f.local[1].octets[15] = 2;
    f.routes[1].address = f.local[1]; f.routes[1].length = 64;
    f.config.local_address_count = f.config.allowed_prefix_count = 2;
    f.config.resolver = nullptr;
    std::unique_ptr<ConfigSnapshot> config;
    if (make_config_snapshot(&f.config, config) != WGC_OK) return {};
    return config;
}
void word(Bytes& bytes, std::size_t offset, std::size_t value) {
    bytes[offset] = static_cast<std::byte>((value >> 8) & 255);
    bytes[offset + 1] = static_cast<std::byte>(value & 255);
}
unsigned get(const Bytes& bytes, std::size_t offset) { return std::to_integer<unsigned>(bytes[offset]); }
Bytes ip(bool ipv6, bool incoming, unsigned protocol, const Bytes& body) {
    const std::size_t header = ipv6 ? 40 : 20;
    Bytes bytes(header + body.size());
    bytes[0] = ipv6 ? std::byte{0x60} : std::byte{0x45};
    word(bytes, ipv6 ? 4 : 2, ipv6 ? body.size() : bytes.size());
    bytes[ipv6 ? 6 : 9] = static_cast<std::byte>(protocol);
    bytes[ipv6 ? 7 : 8] = std::byte{64};
    const auto source = address(ipv6, incoming), destination = address(ipv6, !incoming);
    std::copy_n(source.octets.begin(), ipv6 ? 16 : 4, bytes.begin() + (ipv6 ? 8 : 12));
    std::copy_n(destination.octets.begin(), ipv6 ? 16 : 4, bytes.begin() + (ipv6 ? 24 : 16));
    std::copy(body.begin(), body.end(), bytes.begin() + header);
    return bytes;
}
Bytes packet(bool ipv6, bool incoming, InnerProtocol protocol = InnerProtocol::udp,
             std::size_t payload = 0, unsigned flags = 0x10) {
    Bytes body((protocol == InnerProtocol::udp ? 8 : 20) + payload);
    word(body, 0, incoming ? 53 : 40000); word(body, 2, incoming ? 40000 : 53);
    if (protocol == InnerProtocol::udp) { word(body, 4, body.size()); word(body, 6, 1); }
    else {
        body[4] = std::byte{1}; body[5] = std::byte{2}; body[6] = std::byte{3}; body[7] = std::byte{4};
        body[12] = std::byte{0x50}; body[13] = static_cast<std::byte>(flags);
    }
    return ip(ipv6, incoming, static_cast<unsigned>(protocol), body);
}
Bytes error_packet(bool ipv6, bool incoming, const Bytes& original, unsigned type, unsigned code = 0) {
    const auto quoted = std::min(original.size(), static_cast<std::size_t>(ipv6 ? 48 : 28));
    Bytes body(8 + quoted);
    body[0] = static_cast<std::byte>(type); body[1] = static_cast<std::byte>(code);
    std::copy_n(original.begin(), quoted, body.begin() + 8);
    return ip(ipv6, incoming, ipv6 ? 58 : 1, body);
}
std::uint64_t drops(const PacketPolicy& policy) {
    std::uint64_t count{};
    for (auto value : policy.counters().transmit_drops) count += value;
    for (auto value : policy.counters().receive_drops) count += value;
    return count;
}
bool expect(PacketPolicy& policy, PacketDirection direction, const Bytes& bytes, Status expected, FlowId id = {}) {
    const auto before = drops(policy);
    FlowId output{999};
    CHECK(policy.validate(direction, bytes, output) == expected);
    CHECK(output.value == (expected == Status::ok ? id.value : 0));
    CHECK(drops(policy) == before + (expected == Status::ok ? 0 : 1));
    return true;
}
bool permit(PacketPolicy& policy, bool ipv6, InnerProtocol protocol, FlowId& id) {
    CHECK(policy.permit_flow(protocol, {address(ipv6, false), 40000}, {address(ipv6, true), 53}, id) == Status::ok);
    CHECK(id.value != 0);
    return true;
}

bool envelopes() {
    auto config = configuration(); CHECK(config);
    for (const bool ipv6 : {false, true}) {
        PacketPolicy policy(config->view());
        FlowId udp, tcp;
        CHECK(permit(policy, ipv6, InnerProtocol::udp, udp));
        const auto outbound = packet(ipv6, false), inbound = packet(ipv6, true);
        CHECK(expect(policy, rx, inbound, Status::denied)); // registration grants no unsolicited RX
        CHECK(expect(policy, tx, outbound, Status::ok, udp));
        CHECK(expect(policy, rx, inbound, Status::ok, udp));
        for (auto direction : {tx, rx}) {
            const auto& original = direction == tx ? outbound : inbound;
            for (std::size_t length = 0; length < original.size(); ++length) {
                Bytes shortened(original.begin(), original.begin() + length);
                CHECK(expect(policy, direction, shortened, Status::invalid_argument));
            }
            auto changed = original; changed.push_back(std::byte{});
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            changed = original; changed[0] = std::byte{0x50};
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            auto oversized = packet(ipv6, direction == rx, InnerProtocol::udp, 1421 - (ipv6 ? 48 : 28));
            CHECK(expect(policy, direction, oversized, Status::buffer_too_small));
            auto maximum = packet(ipv6, direction == rx, InnerProtocol::udp, 1420 - (ipv6 ? 48 : 28));
            CHECK(expect(policy, direction, maximum, Status::ok, udp));
            changed = original;
            changed[(ipv6 ? (direction == tx ? 8 : 24) : (direction == tx ? 12 : 16)) + (ipv6 ? 15 : 3)] = std::byte{3};
            CHECK(expect(policy, direction, changed, Status::denied)); // exact local required
            changed = original; changed[ipv6 ? (direction == tx ? 24 : 8) : (direction == tx ? 16 : 12)] = std::byte{0xff};
            CHECK(expect(policy, direction, changed, Status::denied)); // excluded or multicast remote
            changed = original;
            changed[(ipv6 ? (direction == tx ? 24 : 8) : (direction == tx ? 16 : 12)) + (ipv6 ? 15 : 3)] = std::byte{99};
            CHECK(expect(policy, direction, changed, Status::denied)); // allowed address, unregistered tuple
            const auto header = ipv6 ? 40 : 20;
            for (unsigned length : {0, 7, 9}) {
                changed = original; word(changed, header + 4, length);
                CHECK(expect(policy, direction, changed, Status::invalid_argument));
            }
            changed = original; word(changed, header, 0);
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            changed = original; word(changed, header + (direction == tx ? 2 : 0), 54);
            CHECK(expect(policy, direction, changed, Status::denied));
            changed = original; word(changed, header + 6, 0);
            CHECK(expect(policy, direction, changed, ipv6 ? Status::invalid_argument : Status::ok, udp));
            if (ipv6) {
                for (unsigned next : {0, 43, 44, 50, 51, 60, 59}) {
                    changed = original; changed[6] = static_cast<std::byte>(next);
                    CHECK(expect(policy, direction, changed, Status::denied));
                }
                changed = original; word(changed, 4, 0);
                CHECK(expect(policy, direction, changed, Status::denied));
            } else {
                for (unsigned fragment : {0x8000, 0x2000, 1}) {
                    changed = original; word(changed, 6, fragment);
                    CHECK(expect(policy, direction, changed, Status::denied));
                }
                changed = original; word(changed, 6, 0x4000);
                CHECK(expect(policy, direction, changed, Status::ok, udp));
                changed = original; changed[0] = std::byte{0x44};
                CHECK(expect(policy, direction, changed, Status::invalid_argument));
                changed = original; changed[0] = std::byte{0x4f};
                CHECK(expect(policy, direction, changed, Status::invalid_argument));
                changed = original; changed.insert(changed.begin() + 20, 4, std::byte{});
                changed[0] = std::byte{0x46}; word(changed, 2, changed.size());
                CHECK(expect(policy, direction, changed, Status::denied));
                changed = original; changed[9] = std::byte{99};
                CHECK(expect(policy, direction, changed, Status::denied));
            }
        }
        CHECK(permit(policy, ipv6, InnerProtocol::tcp, tcp));
        CHECK(expect(policy, tx, packet(ipv6, false, InnerProtocol::tcp), Status::denied));
        CHECK(expect(policy, rx, packet(ipv6, true, InnerProtocol::tcp, 0, 0x12), Status::denied));
        CHECK(expect(policy, tx, packet(ipv6, false, InnerProtocol::tcp, 0, 2), Status::ok, tcp));
        CHECK(expect(policy, rx, packet(ipv6, true, InnerProtocol::tcp, 0, 2), Status::denied));
        CHECK(expect(policy, rx, packet(ipv6, true, InnerProtocol::tcp, 0, 0x12), Status::ok, tcp));
        for (auto direction : {tx, rx}) {
            CHECK(expect(policy, direction, packet(ipv6, direction == rx, InnerProtocol::tcp, 7), Status::ok, tcp));
            CHECK(expect(policy, direction, packet(ipv6, direction == rx, InnerProtocol::tcp, 0, 0x11), Status::ok, tcp));
            CHECK(expect(policy, direction, packet(ipv6, direction == rx, InnerProtocol::tcp, 0, 4), Status::ok, tcp));
            const auto header = ipv6 ? 40 : 20;
            auto changed = packet(ipv6, direction == rx, InnerProtocol::tcp);
            changed[header + 12] = std::byte{0x40};
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            changed[header + 12] = std::byte{0xf0};
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            changed[header + 12] = std::byte{0x51};
            CHECK(expect(policy, direction, changed, Status::denied));
            CHECK(expect(policy, direction, packet(ipv6, direction == rx, InnerProtocol::tcp, 0, 3), Status::invalid_argument));
            CHECK(expect(policy, direction, packet(ipv6, direction == rx, InnerProtocol::tcp, 0, 0x30), Status::denied));
            CHECK(expect(policy, direction, packet(ipv6, direction == rx, InnerProtocol::tcp, 1, 2), Status::denied));
            changed = packet(ipv6, direction == rx, InnerProtocol::tcp, 4);
            changed[header + 12] = std::byte{0x60}; changed[header + 20] = std::byte{2}; changed[header + 21] = std::byte{1};
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            changed[header + 21] = std::byte{5};
            CHECK(expect(policy, direction, changed, Status::invalid_argument));
            changed[header + 21] = std::byte{4};
            CHECK(expect(policy, direction, changed, Status::ok, tcp));
        }
        CHECK(policy.retire_flow(udp) == Status::ok);
        CHECK(expect(policy, rx, inbound, Status::denied));
        CHECK(policy.counters().receive_drops[static_cast<std::size_t>(PacketDrop::unsolicited)] > 0);
    }
    auto disabled = config->view(); disabled.local_addresses = disabled.local_addresses.first(1); disabled.allowed = disabled.allowed.first(1);
    PacketPolicy v4_only(disabled);
    CHECK(expect(v4_only, rx, packet(true, true), Status::denied));
    disabled.allowed = {};
    PacketPolicy empty(disabled);
    CHECK(expect(empty, tx, packet(false, false), Status::denied));
    return true;
}

bool related_errors() {
    auto config = configuration(); CHECK(config);
    for (bool ipv6 : {false, true}) for (auto protocol : {InnerProtocol::tcp, InnerProtocol::udp}) {
        PacketPolicy policy(config->view());
        FlowId id; CHECK(permit(policy, ipv6, protocol, id));
        auto sent = packet(ipv6, false, protocol, 0, 2);
        auto error = error_packet(ipv6, true, sent, ipv6 ? 1 : 3);
        CHECK(expect(policy, rx, error, Status::denied)); // permitted but not transmitted
        CHECK(expect(policy, tx, sent, Status::ok, id));
        CHECK(expect(policy, rx, error, Status::ok, id));
        const auto header = ipv6 ? 40u : 20u;
        for (unsigned type : (ipv6 ? std::vector<unsigned>{1,2,3,4} : std::vector<unsigned>{3,11,12}))
            CHECK(expect(policy, rx, error_packet(ipv6, true, sent, type), Status::ok, id));
        auto changed = error; changed[header] = ipv6 ? std::byte{128} : std::byte{8};
        CHECK(expect(policy, rx, changed, Status::denied));
        changed = error; changed[header + 1] = std::byte{255};
        CHECK(expect(policy, rx, changed, Status::denied));
        changed = error; changed[header + 8] = std::byte{0x50};
        CHECK(expect(policy, rx, changed, Status::invalid_argument));
        changed = error; changed.pop_back(); word(changed, ipv6 ? 4 : 2, changed.size() - (ipv6 ? 40 : 0));
        CHECK(expect(policy, rx, changed, Status::invalid_argument));
        changed = error; word(changed, header + 8 + (ipv6 ? 4 : 2), ipv6 ? 2 : 22);
        CHECK(expect(policy, rx, changed, Status::invalid_argument));
        changed = error; word(changed, header + 8 + header, 40001);
        CHECK(expect(policy, rx, changed, Status::denied));
        changed = error; changed[header + 8 + header + 6] ^= std::byte{1};
        CHECK(expect(policy, rx, changed, Status::denied));
        changed = error; changed[header + 8 + (ipv6 ? 6 : 9)] = ipv6 ? std::byte{58} : std::byte{1};
        CHECK(expect(policy, rx, changed, Status::denied)); // no nested ICMP processing
        changed = error; changed[(ipv6 ? 8 : 12) + (ipv6 ? 15 : 3)] = std::byte{99};
        CHECK(expect(policy, rx, changed, Status::ok, id)); // allowed router, related quoted flow
        auto reply = packet(ipv6, true, protocol);
        auto outgoing_error = error_packet(ipv6, false, reply, ipv6 ? 3 : 11);
        CHECK(expect(policy, tx, outgoing_error, Status::denied));
        CHECK(expect(policy, rx, reply, Status::ok, id));
        CHECK(expect(policy, tx, outgoing_error, Status::ok, id));
        changed = outgoing_error; changed[(ipv6 ? 24 : 16) + (ipv6 ? 15 : 3)] = std::byte{99};
        CHECK(expect(policy, tx, changed, Status::denied));
        auto next = packet(ipv6, false, protocol, 1);
        CHECK(expect(policy, tx, next, Status::ok, id));
        CHECK(expect(policy, rx, error, Status::denied)); // older packet signature
        CHECK(expect(policy, rx, error_packet(ipv6, true, next, ipv6 ? 2 : 3), Status::ok, id));
        CHECK(policy.retire_flow(id) == Status::ok);
        CHECK(expect(policy, rx, error, Status::denied));
        CHECK(policy.counters().receive_drops[static_cast<std::size_t>(PacketDrop::unrelated)] > 0);
    }
    return true;
}

bool flow_admission() {
    auto config = configuration(); CHECK(config);
    PacketPolicy policy(config->view());
    FlowId id{999};
    auto local = Endpoint{address(false, false), 40000}, remote = Endpoint{address(false, true), 53};
    CHECK(policy.permit_flow(InnerProtocol::udp, local, remote, id) == Status::ok);
    const auto original = id;
    const auto old_sent = packet(false, false, InnerProtocol::udp, 5);
    const auto old_reply = packet(false, true, InnerProtocol::udp, 5);
    const auto stale_inbound_error = error_packet(false, true, old_sent, 3);
    const auto stale_outbound_error = error_packet(false, false, old_reply, 11);
    CHECK(expect(policy, tx, old_sent, Status::ok, original));
    CHECK(expect(policy, rx, old_reply, Status::ok, original));
    CHECK(expect(policy, rx, stale_inbound_error, Status::ok, original));
    CHECK(expect(policy, tx, stale_outbound_error, Status::ok, original));
    CHECK(policy.permit_flow(InnerProtocol::udp, local, remote, id) == Status::invalid_argument && id.value == 0);
    auto invalid_local = local; invalid_local.address.octets[3] = std::byte{3};
    CHECK(policy.permit_flow(InnerProtocol::udp, invalid_local, remote, id) == Status::denied && id.value == 0);
    auto excluded = remote; excluded.address.octets[1] = std::byte{78};
    CHECK(policy.permit_flow(InnerProtocol::udp, local, excluded, id) == Status::denied && id.value == 0);
    auto zero = local; zero.port = 0;
    CHECK(policy.permit_flow(InnerProtocol::udp, zero, remote, id) == Status::invalid_argument && id.value == 0);
    CHECK(policy.permit_flow(static_cast<InnerProtocol>(99), local, remote, id) == Status::invalid_argument && id.value == 0);
    CHECK(policy.permit_flow(InnerProtocol::udp, local, {address(true, true), 53}, id) == Status::invalid_argument && id.value == 0);
    std::array<FlowId, packet_flow_capacity> ids{}; ids[0] = original;
    for (std::size_t i = 1; i < ids.size(); ++i) {
        local.port = static_cast<std::uint16_t>(40000 + i);
        CHECK(policy.permit_flow(InnerProtocol::udp, local, remote, ids[i]) == Status::ok);
        CHECK(ids[i].value > ids[i-1].value);
    }
    local.port = 50000;
    CHECK(policy.permit_flow(InnerProtocol::udp, local, remote, id) == Status::exhausted && id.value == 0);
    for (auto flow : ids) CHECK(policy.retire_flow(flow) == Status::ok);
    CHECK(policy.retire_flow(original) == Status::closed);
    CHECK(expect(policy, rx, old_reply, Status::denied));
    CHECK(expect(policy, rx, stale_inbound_error, Status::denied));
    local.port = 40000;
    CHECK(policy.permit_flow(InnerProtocol::udp, local, remote, id) == Status::ok && id.value > ids.back().value);
    CHECK(expect(policy, rx, old_reply, Status::denied)); // actual old state was cleared
    CHECK(expect(policy, rx, stale_inbound_error, Status::denied));
    CHECK(expect(policy, tx, stale_outbound_error, Status::denied));
    CHECK(expect(policy, tx, packet(false, false, InnerProtocol::udp, 6), Status::ok, id));
    CHECK(expect(policy, rx, stale_inbound_error, Status::denied)); // different new signature
    CHECK(expect(policy, rx, old_reply, Status::ok, id)); // tuple permission is not UDP freshness
    CHECK(expect(policy, tx, old_sent, Status::ok, id));
    CHECK(expect(policy, rx, stale_inbound_error, Status::ok, id)); // identical metadata is indistinguishable
    return true;
}

bool length_fuzz() {
    auto config = configuration(); CHECK(config);
    PacketPolicy policy(config->view());
    struct Seed { Bytes bytes; FlowId flow; bool ipv6{}; unsigned category{}; };
    std::array<std::array<Seed, 6>, 2> seeds;
    std::array<Bytes, 2> udp_tx, udp_rx;
    std::array<FlowId, 2> udp_ids;
    for (unsigned family = 0; family < 2; ++family) {
        const bool ipv6 = family != 0;
        FlowId udp, tcp;
        CHECK(permit(policy, ipv6, InnerProtocol::udp, udp));
        CHECK(permit(policy, ipv6, InnerProtocol::tcp, tcp));
        udp_ids[family] = udp;
        udp_tx[family] = packet(ipv6, false, InnerProtocol::udp, 9);
        udp_rx[family] = packet(ipv6, true, InnerProtocol::udp, 9);
        CHECK(expect(policy, tx, udp_tx[family], Status::ok, udp));
        CHECK(expect(policy, rx, udp_rx[family], Status::ok, udp));
        CHECK(expect(policy, tx, packet(ipv6, false, InnerProtocol::tcp, 0, 2), Status::ok, tcp));
        CHECK(expect(policy, rx, packet(ipv6, true, InnerProtocol::tcp, 0, 0x12), Status::ok, tcp));
        for (unsigned direction = 0; direction < 2; ++direction) {
            const bool incoming = direction != 0;
            auto tcp_packet = packet(ipv6, incoming, InnerProtocol::tcp, 9);
            CHECK(expect(policy, incoming ? rx : tx, tcp_packet, Status::ok, tcp));
            seeds[direction][family*3] = {incoming ? udp_rx[family] : udp_tx[family], udp, ipv6, 0};
            seeds[direction][family*3+1] = {tcp_packet, tcp, ipv6, 1};
            seeds[direction][family*3+2] = {
                error_packet(ipv6, incoming, incoming ? udp_tx[family] : udp_rx[family], ipv6 ? 1 : 3),
                udp, ipv6, 2};
        }
    }
    std::uint32_t random_state = 0x6d73521;
    auto random = [&]() { random_state ^= random_state << 13; random_state ^= random_state >> 17; random_state ^= random_state << 5; return random_state; };
    struct Coverage {
        std::uint64_t accepted{}, rejected{}, truncated{}, mutated{}, randomized{}, deep_mutations{};
        std::array<unsigned, 6> valid_seeds{};
    };
    std::array<Coverage, 2> coverage{};
    // Each six-round block covers every family/protocol seed in both directions.
    // Mutation mode changes only between complete blocks, avoiding correlations
    // that could exclude a seed from the unmodified positive controls.
    for (unsigned iteration = 0; iteration < 16000; ++iteration) {
        const auto seed_index = iteration % 6;
        const auto mode = (iteration / 6) % 4;
        for (unsigned direction = 0; direction < 2; ++direction) {
            const auto& seed = seeds[direction][seed_index];
            auto& observed = coverage[direction];
            const auto packet_direction = direction == 0 ? tx : rx;
            const auto header = seed.ipv6 ? 40u : 20u;
            if (seed.category == 2) {
                // Earlier accepted mutations can change the stored signature.
                // Restore both real directions before testing a related quote.
                const auto family = seed.ipv6 ? 1u : 0u;
                CHECK(expect(policy, tx, udp_tx[family], Status::ok, udp_ids[family]));
                CHECK(expect(policy, rx, udp_rx[family], Status::ok, udp_ids[family]));
            }
            Bytes bytes = seed.bytes;
            bool deep_mutation = false;
            if (mode == 0) ++observed.valid_seeds[seed_index];
            else if (mode == 1) {
                bytes.resize(random() % seed.bytes.size()); // always strictly truncated
                ++observed.truncated;
            } else if (mode == 2) {
                if ((iteration / 24) % 2 == 0) {
                    const auto field = seed.ipv6 ? 4u : 2u;
                    word(bytes, field, ((get(bytes, field) << 8) | get(bytes, field + 1)) ^ 1u);
                } else {
                    deep_mutation = true;
                    if (seed.category == 0) {
                        word(bytes, header + 4, ((get(bytes, header + 4) << 8) | get(bytes, header + 5)) ^ 1u);
                    } else if (seed.category == 1) bytes[header + 12] = std::byte{0x40};
                    else {
                        const auto field = header + 8 + (seed.ipv6 ? 4 : 2);
                        word(bytes, field, ((get(bytes, field) << 8) | get(bytes, field + 1)) ^ 1u);
                    }
                    ++observed.deep_mutations;
                }
                CHECK(bytes != seed.bytes);
                ++observed.mutated;
            } else {
                bytes.resize(random() % 1601);
                for (unsigned mutation = 0; mutation < 1 + iteration % 5 && !bytes.empty(); ++mutation)
                    bytes[random() % bytes.size()] ^= static_cast<std::byte>(1u << (random() % 8));
                if (bytes == seed.bytes && !bytes.empty()) bytes[0] ^= std::byte{1};
                CHECK(bytes != seed.bytes);
                ++observed.randomized;
            }
            // Fresh exact-sized allocation: ASan sees reads beyond short inputs,
            // not just beyond a span that still points into a larger allocation.
            const Bytes exact(bytes.begin(), bytes.end());
            const auto before = drops(policy);
            const auto reasons_before = direction == 0 ? policy.counters().transmit_drops : policy.counters().receive_drops;
            FlowId result{999};
            const auto status = policy.validate(packet_direction, exact, result);
            if (mode == 0) CHECK(status == Status::ok && result.value == seed.flow.value);
            if (mode == 1 || mode == 2) CHECK(status != Status::ok);
            if (deep_mutation) {
                const auto reason = seed.category == 2 ? PacketDrop::unrelated : PacketDrop::malformed;
                const auto& reasons = direction == 0 ? policy.counters().transmit_drops : policy.counters().receive_drops;
                const auto index = static_cast<std::size_t>(reason);
                CHECK(reasons[index] == reasons_before[index] + 1); // passed address admission
            }
            if (status == Status::ok) {
                ++observed.accepted;
                CHECK(result.value != 0 && exact.size() <= config->view().mtu);
                CHECK(exact.size() >= header);
                const auto stated = (get(exact, seed.ipv6 ? 4 : 2) << 8) | get(exact, seed.ipv6 ? 5 : 3);
                CHECK(exact.size() == stated + (seed.ipv6 ? 40 : 0));
                CHECK(drops(policy) == before);
            } else {
                ++observed.rejected;
                CHECK(result.value == 0 && drops(policy) == before + 1);
                CHECK(status == Status::invalid_argument || status == Status::denied || status == Status::buffer_too_small);
            }
        }
    }
    for (unsigned direction = 0; direction < 2; ++direction) {
        const auto& observed = coverage[direction];
        CHECK(observed.accepted + observed.rejected == 16000);
        CHECK(observed.accepted > 0 && observed.rejected > 0 && observed.deep_mutations > 0);
        CHECK(observed.truncated > 0 && observed.mutated > 0 && observed.randomized > 0);
        for (auto count : observed.valid_seeds) CHECK(count > 0);
        std::printf("length fuzz %s: 16000 validations, %llu accepted, %llu rejected; %llu truncations, %llu length/header mutations (%llu beyond addresses), %llu randomized; all 6 valid seeds covered\n",
            direction == 0 ? "TX" : "RX",
            static_cast<unsigned long long>(observed.accepted), static_cast<unsigned long long>(observed.rejected),
            static_cast<unsigned long long>(observed.truncated), static_cast<unsigned long long>(observed.mutated),
            static_cast<unsigned long long>(observed.deep_mutations), static_cast<unsigned long long>(observed.randomized));
    }
    return true;
}
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    bool passed = false;
    if (std::strcmp(argv[1], "ip-envelopes") == 0) passed = envelopes();
    else if (std::strcmp(argv[1], "related-errors") == 0) passed = related_errors();
    else if (std::strcmp(argv[1], "flow-admission") == 0) passed = flow_admission();
    else if (std::strcmp(argv[1], "length-fuzz") == 0) passed = length_fuzz();
    else return 2;
    if (!passed) return 1;
    std::printf("packet %s: %u checks passed\n", argv[1], checks);
    return network_attempts() == 0 ? 0 : 1;
}
