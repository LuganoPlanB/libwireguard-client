// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "datagram.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr std::uint64_t budget = 3000000000;
using Tunnel = std::unique_ptr<wgc_tunnel, decltype(&wgc_release)>;
using Flow = std::unique_ptr<wgc_datagram, decltype(&wgc_udp_release)>;
using Stream = std::unique_ptr<wgc_stream, decltype(&wgc_stream_release)>;
void require(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
wgc_address address(std::array<std::uint8_t, 4> bytes) {
    wgc_address result{}; result.family = WGC_IPV4;
    std::copy(bytes.begin(), bytes.end(), result.octets); return result;
}
void pass(const char* name, unsigned mtu) { std::cout << "PASS " << name << " mtu=" << mtu << '\n'; }
std::array<std::uint8_t, 32> key(const std::string& text) {
    require(text.size() == 64, "synthetic input length");
    std::array<std::uint8_t, 32> result{};
    for (std::size_t i = 0; i < result.size(); ++i)
        result[i] = static_cast<std::uint8_t>(std::stoul(text.substr(i * 2, 2), nullptr, 16));
    return result;
}
Flow open(wgc_tunnel* tunnel, wgc_endpoint endpoint) {
    wgc_datagram* out{};
    require(wgc_udp_open(tunnel, &endpoint, &out) == WGC_OK && out, "open connected flow");
    return Flow(out, wgc_udp_release);
}
void receive(wgc_datagram* flow, wgc_endpoint remote, const std::vector<std::uint8_t>& expected) {
    std::array<std::uint8_t, 1420> buffer{};
    std::size_t count = 9999; wgc_endpoint source{};
    require(wgc_udp_recv(flow, buffer.data(), buffer.size(), &count, &source, budget) == WGC_OK, "receive echo");
    require(count == expected.size() && std::equal(expected.begin(), expected.end(), buffer.begin()), "whole message equality");
    require(std::memcmp(&source, &remote, sizeof(source)) == 0, "immutable sender metadata");
}
void empty_queue(wgc_datagram* flow) {
    std::uint8_t buffer = 0xa5; std::size_t count = 77;
    wgc_endpoint source; std::memset(&source, 0xa5, sizeof(source));
    require(wgc_udp_recv(flow, &buffer, 1, &count, &source, 0) == WGC_TIMEOUT && count == 0 && buffer == 0xa5, "no trailing or wrong-sender message");
    const wgc_endpoint zero{};
    require(std::memcmp(&source, &zero, sizeof(source)) == 0, "failure source reset");
}
void run(wgc_config config, unsigned mtu, bool warm = true) {
    config.mtu = mtu;
    wgc_tunnel* raw{}; require(wgc_open(&config, &raw) == WGC_OK && raw, "open tunnel");
    Tunnel tunnel(raw, wgc_release);
    const wgc_endpoint direct{address({10,77,0,1}), 7007, 0};
    const wgc_endpoint routed{address({198,18,0,9}), 7007, 0};
    // Warm up authentication with real TCP, independent of UDP message tests.
    wgc_stream* stream{};
    Stream tcp(nullptr, wgc_stream_release);
    if (warm) {
    // Same-key rapid restarts may reach the peer's 20ms initiation flood
    // protection; allow the ordinary upstream handshake retry, without sleeps
    // or protocol changes. Message operations retain their separate 3s budget.
    const auto dialed = wgc_dial(raw, &direct, UINT64_C(10000000000), &stream);
    if (dialed != WGC_OK) std::cerr << "warmup mtu=" << mtu << " error=" << dialed << '\n';
    require(dialed == WGC_OK, "TCP warmup dial");
    tcp.reset(stream);
    std::size_t transferred{}; std::uint8_t warmup = 0x71;
    require(wgc_write(stream, &warmup, 1, &transferred, budget) == WGC_OK && transferred == 1, "TCP warmup write");
    require(wgc_read(stream, &warmup, 1, &transferred, budget) == WGC_OK && transferred == 1 && warmup == 0x71, "TCP warmup read");
    }
    auto first = open(raw, direct), second = open(raw, direct), third = open(raw, routed);
    pass("open-distinct-connected-flows", mtu);
    require(wgc_udp_send(first.get(), nullptr, 0, budget) == WGC_OK, "send empty");
    std::size_t count = 42; wgc_endpoint source{};
    require(wgc_udp_recv(first.get(), nullptr, 0, &count, &source, budget) == WGC_OK && count == 0 &&
            std::memcmp(&source, &direct, sizeof(source)) == 0, "empty delivery and source");
    pass("empty-message", mtu);
    const std::size_t limit = mtu - 28;
    std::vector<std::uint8_t> bytes(limit);
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<std::uint8_t>(i * 37 + mtu);
    require(wgc_udp_send(first.get(), bytes.data(), bytes.size(), budget) == WGC_OK, "send exact MTU limit");
    receive(first.get(), direct, bytes); pass("binary-exact-limit", mtu);
    bytes.push_back(0x5a);
    require(wgc_udp_send(first.get(), bytes.data(), bytes.size(), 0) == WGC_TOO_LARGE, "reject limit plus one");
    empty_queue(first.get()); pass("oversize-no-send", mtu);
    const std::vector<std::vector<std::uint8_t>> messages{{0,1,0,255}, {19}, {1,2,3,4,5,6,7}};
    for (const auto& message : messages)
        require(wgc_udp_send(first.get(), message.data(), message.size(), budget) == WGC_OK, "queue discrete messages");
    const std::vector<std::uint8_t> other{9,8,7,0,255};
    require(wgc_udp_send(second.get(), other.data(), other.size(), budget) == WGC_OK, "second tuple");
    require(wgc_udp_send(third.get(), other.data(), other.size(), budget) == WGC_OK, "routed tuple");
    receive(second.get(), direct, other); receive(third.get(), routed, other);
    for (const auto& message : messages) receive(first.get(), direct, message);
    pass("FIFO-no-concatenation-flow-isolation", mtu);
    require(wgc_udp_send(first.get(), other.data(), other.size(), budget) == WGC_OK, "send short receive case");
    std::array<std::uint8_t, 2> small{0xa5,0xa5};
    count = 99; std::memset(&source, 0xa5, sizeof(source));
    require(wgc_udp_recv(first.get(), small.data(), small.size(), &count, &source, budget) == WGC_TOO_LARGE && count == other.size(), "required size on short buffer");
    require(small[0] == 0xa5 && small[1] == 0xa5, "short receive leaves buffer unchanged");
    const wgc_endpoint zero{}; require(std::memcmp(&source, &zero, sizeof(source)) == 0, "short receive clears source");
    empty_queue(first.get()); pass("short-buffer-drops-whole", mtu);
    require(wgc_udp_send(first.get(), other.data(), other.size(), budget) == WGC_OK, "send zero-capacity case");
    require(wgc_udp_recv(first.get(), nullptr, 0, &count, &source, budget) == WGC_TOO_LARGE && count == other.size(), "zero capacity nonempty drops");
    empty_queue(first.get()); empty_queue(second.get()); empty_queue(third.get());
    pass("zero-capacity-and-wrong-sender", mtu);
    wgc_endpoint excluded{address({203,0,113,9}), 7007, 0}; wgc_datagram* denied{};
    require(wgc_udp_open(raw, &excluded, &denied) == WGC_DENIED && !denied, "excluded destination");
    excluded = direct; excluded.address.octets[15] = 1;
    require(wgc_udp_open(raw, &excluded, &denied) == WGC_DENIED && !denied, "noncanonical IPv4");
    excluded = {}; excluded.address.family = WGC_IPV6; excluded.address.octets[0] = 0x20; excluded.port = 7007;
    require(wgc_udp_open(raw, &excluded, &denied) == WGC_DENIED && !denied, "missing IPv6 family denied");
    require(wgc_udp_send(first.get(), nullptr, 1, 0) == WGC_INVALID, "invalid send buffer");
    require(wgc_udp_recv(first.get(), nullptr, 1, &count, &source, 0) == WGC_INVALID && count == 0, "invalid receive buffer");
    pass("policy-and-argument-failures", mtu);
    require(wgc_close(raw) == WGC_OK, "close tunnel");
}
}
static_assert(wgc::datagram_payload_limit(wgc::AddressFamily::ipv4, 1420) == 1392);
static_assert(wgc::datagram_payload_limit(wgc::AddressFamily::ipv6, 1420) == 1372);
int main(int argc, char** argv) {
    try {
        std::string private_text, peer_text; unsigned port{};
        require(static_cast<bool>(std::cin >> private_text >> peer_text >> port) && port > 0 && port <= 65535, "synthetic input");
        auto private_key = key(private_text), peer_key = key(peer_text);
        std::fill(private_text.begin(), private_text.end(), '\0'); std::fill(peer_text.begin(), peer_text.end(), '\0');
        const auto local = address({10,77,0,2});
        const std::array<wgc_prefix, 2> allowed{{{address({10,77,0,1}),32}, {address({198,18,0,0}),24}}};
        wgc_config config{}; config.size = sizeof(config); config.version = WGC_ABI_VERSION;
        config.private_key = private_key.data(); config.private_key_size = 32;
        config.peer_key = peer_key.data(); config.peer_key_size = 32;
        config.local_addresses = &local; config.local_address_count = 1;
        config.allowed_prefixes = allowed.data(); config.allowed_prefix_count = allowed.size();
        config.peer = {address({127,0,0,1}), static_cast<std::uint16_t>(port), 0};
        if (argc == 2) {
            const auto mtu = static_cast<unsigned>(std::stoul(argv[1]));
            require(mtu == 576 || mtu == 1280 || mtu == 1420, "cold-start MTU");
            run(config, mtu, false);
        } else for (const auto mtu : {576U, 1280U, 1420U}) run(config, mtu);
        std::fill(private_key.begin(), private_key.end(), 0); std::fill(peer_key.begin(), peer_key.end(), 0);
        return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL " << error.what() << '\n'; return 1; }
}
