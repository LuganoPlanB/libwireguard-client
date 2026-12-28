// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/engine.hpp"
#include "internal/tunnel.hpp"
#include "stream.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {
std::atomic<unsigned> sockets{}, connects{}, host_queries{}, invalid_network{}, denied_packets{}, dns_packets{};
std::atomic<unsigned> refused_syn{}, silent_syn{}, routed_syn{}, attempts{};
std::atomic<bool> only4{}, observe{};
std::atomic<std::uint64_t> lookup_deadline{};
std::array<std::atomic<std::uint64_t>, 2> dial_deadlines{};
unsigned expected_port{}, checks{};
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
wgc_address local(unsigned family, unsigned last) {
    wgc_address a{}; a.family = family;
    if (family == 4) { a.octets[0] = 10; a.octets[1] = 77; a.octets[3] = static_cast<std::uint8_t>(last); }
    else { a.octets[0] = 0xfd; a.octets[1] = 0x77; a.octets[15] = static_cast<std::uint8_t>(last); }
    return a;
}
const wgc_address routed{4, {198, 18, 0, 9}};
bool same(const wgc_address& a, const wgc_address& b) { return a.family == b.family && !std::memcmp(a.octets, b.octets, 16); }
std::array<std::uint8_t, 32> key(std::string& text) {
    require(text.size() == 64, "synthetic input length"); std::array<std::uint8_t, 32> result{};
    for (unsigned i = 0; i < 32; ++i) result[i] = static_cast<std::uint8_t>(std::stoul(text.substr(i * 2, 2), nullptr, 16));
    std::fill(text.begin(), text.end(), '\0'); return result;
}
using Stream = std::unique_ptr<wgc_stream, decltype(&wgc_stream_release)>;
void identity(wgc_stream* stream, const std::string& expected) {
    const char* name{}; std::size_t length{};
    require(wgc_stream_server_name(stream, &name, &length) == WGC_OK && length == expected.size() &&
            name && !std::memcmp(name, expected.data(), length) && !name[length], "owned original TLS identity");
}
Stream echo(wgc_tunnel* tunnel, std::string name, unsigned family, unsigned pattern) {
    const auto original = name;
    wgc_stream* raw{};
    require(wgc_dial_hostname(tunnel, name.data(), name.size(), family, 7007, 3000000000, &raw) == WGC_OK && raw, "hostname dial");
    Stream stream(raw, wgc_stream_release);
    std::fill(name.begin(), name.end(), 'x'); identity(raw, original);
    std::array<std::uint8_t, 4096> sent{}, received{};
    for (unsigned i = 0; i < sent.size(); ++i) sent[i] = static_cast<std::uint8_t>(i * 37 + pattern);
    for (std::size_t offset = 0; offset < sent.size();) {
        std::size_t count{};
        require(wgc_write(raw, sent.data() + offset, sent.size() - offset, &count, 3000000000) == WGC_OK && count, "hostname echo write"); offset += count;
    }
    for (std::size_t offset = 0; offset < received.size();) {
        std::size_t count{};
        require(wgc_read(raw, received.data() + offset, received.size() - offset, &count, 3000000000) == WGC_OK && count, "hostname echo read"); offset += count;
    }
    require(sent == received, "hostname exact bytes"); ++checks; return stream;
}
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    ++sockets;
    if (family != AF_INET || (type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_DGRAM || protocol != IPPROTO_UDP) ++invalid_network;
    return __real_socket(family, type, protocol);
}
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr* value, socklen_t size) {
    ++connects;
    if (size != sizeof(sockaddr_in) || value->sa_family != AF_INET ||
        ntohs(reinterpret_cast<const sockaddr_in*>(value)->sin_port) != expected_port ||
        ntohl(reinterpret_cast<const sockaddr_in*>(value)->sin_addr.s_addr) != 0x7f000001) ++invalid_network;
    return __real_connect(fd, value, size);
}
extern "C" int __wrap_getaddrinfo(const char*, const char*, const addrinfo*, addrinfo**) { ++host_queries; return EAI_FAIL; }
extern "C" hostent* __wrap_gethostbyname(const char*) { ++host_queries; return nullptr; }
extern "C" hostent* __wrap_gethostbyname2(const char*, int) { ++host_queries; return nullptr; }
extern "C" wgc::Status __real__ZN3wgc6Engine6submitENS_6PacketE(wgc::Engine*, wgc::Packet) noexcept;
extern "C" wgc::Status __wrap__ZN3wgc6Engine6submitENS_6PacketE(wgc::Engine* engine, wgc::Packet packet) noexcept {
    const auto b = packet.bytes();
    auto byte = [&](std::size_t n) { return std::to_integer<unsigned>(b[n]); };
    if (b.size() >= 40) {
        const auto family = byte(0) >> 4;
        const auto header = family == 4 ? (byte(0) & 15) * 4 : 40U;
        const auto protocol = byte(family == 4 ? 9 : 6);
        wgc_address destination{}; destination.family = family;
        std::memcpy(destination.octets, b.data() + (family == 4 ? 16 : 24), family == 4 ? 4 : 16);
        if (protocol == 6) {
            if ((family == 6 && only4) || !(same(destination, routed) || same(destination, local(4, 1)) ||
                same(destination, local(4, 4)) || same(destination, local(4, 5)) || same(destination, local(6, 1)))) ++denied_packets;
            if (b.size() >= header + 20 && (byte(header + 13) & 2)) {
                if (same(destination, local(4, 4))) ++refused_syn;
                if (same(destination, local(4, 5))) ++silent_syn;
                if (same(destination, routed)) ++routed_syn;
            }
        }
        if (protocol == 17 && b.size() >= header + 8) {
            const auto port = byte(header + 2) * 256 + byte(header + 3);
            if (!same(destination, local(4, 1)) || (port != 53 && port != 55)) ++denied_packets;
            ++dns_packets;
        }
    }
    return __real__ZN3wgc6Engine6submitENS_6PacketE(engine, std::move(packet));
}
extern "C" wgc::Status __real__ZN3wgc6Stream9connectedENS_8DeadlineE(wgc::Stream*, wgc::Deadline) noexcept;
extern "C" wgc::Status __wrap__ZN3wgc6Stream9connectedENS_8DeadlineE(wgc::Stream* stream, wgc::Deadline deadline) noexcept {
    if (observe) { const auto slot = attempts.fetch_add(1); if (slot < dial_deadlines.size()) dial_deadlines[slot] = deadline.nanoseconds; }
    return __real__ZN3wgc6Stream9connectedENS_8DeadlineE(stream, deadline);
}
extern "C" wgc::Status __real__ZN3wgc6Tunnel17resolve_addressesESt17basic_string_viewIcSt11char_traitsIcEENS_13AddressFamilyENS_8DeadlineESt4spanINS_7AddressELm18446744073709551615EERm(
    wgc::Tunnel*, std::string_view, wgc::AddressFamily, wgc::Deadline, std::span<wgc::Address>, std::size_t&) noexcept;
extern "C" wgc::Status __wrap__ZN3wgc6Tunnel17resolve_addressesESt17basic_string_viewIcSt11char_traitsIcEENS_13AddressFamilyENS_8DeadlineESt4spanINS_7AddressELm18446744073709551615EERm(
    wgc::Tunnel* tunnel, std::string_view name, wgc::AddressFamily family, wgc::Deadline deadline, std::span<wgc::Address> out, std::size_t& count) noexcept {
    if (observe) lookup_deadline = deadline.nanoseconds;
    return __real__ZN3wgc6Tunnel17resolve_addressesESt17basic_string_viewIcSt11char_traitsIcEENS_13AddressFamilyENS_8DeadlineESt4spanINS_7AddressELm18446744073709551615EERm(tunnel, name, family, deadline, out, count);
}
int main() {
    try {
        std::string first, second; unsigned port;
        require(static_cast<bool>(std::cin >> first >> second >> port) && port > 0 && port <= 65535, "synthetic input");
        expected_port = port; auto private_key = key(first), peer_key = key(second);
        const std::array locals{local(4, 2), local(6, 2)};
        const std::array<wgc_prefix, 5> prefixes{{{local(4, 1), 32}, {routed, 32}, {local(4, 4), 32}, {local(4, 5), 32}, {local(6, 1), 128}}};
        wgc_endpoint resolver{local(4, 1), 53, 0};
        wgc_config config{}; config.size = sizeof(config); config.version = WGC_ABI_VERSION;
        config.private_key = private_key.data(); config.private_key_size = 32; config.peer_key = peer_key.data(); config.peer_key_size = 32;
        config.local_addresses = locals.data(); config.local_address_count = locals.size();
        config.allowed_prefixes = prefixes.data(); config.allowed_prefix_count = prefixes.size();
        config.peer = {{4, {127, 0, 0, 1}}, static_cast<std::uint16_t>(port), 0}; config.mtu = 1420; config.resolver = &resolver;
        auto open = [&] { wgc_tunnel* raw{}; require(wgc_open(&config, &raw) == WGC_OK && raw, "generation open"); return std::unique_ptr<wgc_tunnel, decltype(&wgc_release)>(raw, wgc_release); };
        auto tunnel = open();
        const auto unique = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        auto name = [&](const char* kind) { return unique + "." + kind + ".dns.example.test."; };
        auto resolve = [&](wgc_tunnel* parent, const std::string& text, unsigned family, wgc_error expected, wgc_address wanted, std::size_t capacity = 16) {
            std::array<wgc_address, 16> answers{}; std::memset(answers.data(), 0x5a, sizeof(answers)); const auto before = answers;
            std::size_t count = 99;
            const auto result = wgc_resolve(parent, text.data(), text.size(), family, answers.data(), capacity, &count, 3000000000);
            require(result == expected, "policy resolve status");
            if (expected == WGC_OK) require(count == 1 && same(answers[0], wanted), "only permitted exact answer");
            else require(!count && !std::memcmp(answers.data(), before.data(), sizeof(answers)), "policy failure no partial answers");
            ++checks;
        };
        auto failed_dial = [&](const std::string& text, unsigned family, wgc_error expected, std::uint64_t timeout) {
            wgc_stream* stream = reinterpret_cast<wgc_stream*>(std::uintptr_t{1});
            const auto result = wgc_dial_hostname(tunnel.get(), text.data(), text.size(), family, 7007, timeout, &stream);
            require(result == expected && !stream, "failed hostname dial clears handle"); ++checks;
        };
        resolve(tunnel.get(), name("mixed"), 4, WGC_OK, routed); resolve(tunnel.get(), name("mixed"), 6, WGC_OK, local(6, 1));
        resolve(tunnel.get(), name("denied"), 4, WGC_DENIED, {}); resolve(tunnel.get(), name("denied"), 6, WGC_DENIED, {});
        resolve(tunnel.get(), name("two"), 4, WGC_TOO_LARGE, {}, 1);
        const auto original_name = unique + ".MiXeD.dns.example.test.";
        auto retained = echo(tunnel.get(), original_name, 4, 1);
        { auto stream = echo(tunnel.get(), name("mixed"), 6, 2); }
        { auto stream = echo(tunnel.get(), name("retry"), 4, 3); }
        { auto stream = echo(tunnel.get(), unique + ".AlIaS.dns.example.test.", 4, 6); }
        failed_dial(name("denied"), 4, WGC_DENIED, 3000000000);
        resolve(tunnel.get(), name("rebind"), 4, WGC_OK, routed);
        failed_dial(name("rebind"), 4, WGC_DENIED, 3000000000);
        const auto routed_before_timeout = routed_syn.load();
        observe = true;
        const auto started = std::chrono::steady_clock::now();
        failed_dial(name("retrytimeout"), 4, WGC_TIMEOUT, 300000000);
        observe = false;
        require(attempts == 2 && lookup_deadline && dial_deadlines[0] == lookup_deadline && dial_deadlines[1] == lookup_deadline,
                "one exact deadline through DNS and both retry candidates");
        require(std::chrono::steady_clock::now() - started < std::chrono::milliseconds(600) && silent_syn >= 1 && routed_syn == routed_before_timeout,
                "timeout during second candidate prevents third attempt");
        resolve(tunnel.get(), name("changed"), 4, WGC_OK, routed);
        require(wgc_close(tunnel.get()) == WGC_OK, "close original generation");
        auto old = std::move(tunnel); only4 = true;
        config.local_address_count = 1; config.allowed_prefix_count = 4; resolver.port = 55;
        tunnel = open();
        resolve(tunnel.get(), name("changed"), 4, WGC_OK, local(4, 1));
        { auto stream = echo(tunnel.get(), name("changed"), 4, 4); }
        const auto before_forbidden = dns_packets.load();
        resolve(tunnel.get(), name("good"), 6, WGC_DENIED, {});
        failed_dial(name("good"), 6, WGC_DENIED, 3000000000);
        resolve(old.get(), name("good"), 4, WGC_CLOSED, {});
        require(dns_packets == before_forbidden, "forbidden family and old generation emit zero queries");
        std::uint8_t byte = 0x5a; std::size_t count = 99;
        require(wgc_read(retained.get(), &byte, 1, &count, 0) == WGC_CLOSED && !count && byte == 0x5a, "old stream cannot access reopened generation");
        identity(retained.get(), original_name); ++checks; retained.reset(); old.reset();
        { auto stream = echo(tunnel.get(), "10.77.0.1", 4, 5); }
        {
            wgc_stream* raw{}; const wgc_endpoint endpoint{local(4, 1), 7007, 0};
            require(wgc_dial(tunnel.get(), &endpoint, 3000000000, &raw) == WGC_OK && raw, "numeric dial remains available");
            Stream stream(raw, wgc_stream_release); const char* text = "clear"; std::size_t length = 99;
            require(wgc_stream_server_name(raw, &text, &length) == WGC_OK && !text && !length, "numeric dial no invented hostname"); ++checks;
        }
        require(wgc_close(tunnel.get()) == WGC_OK, "close changed resolver generation");
        if (!(checks == 22 && dns_packets == 16 && !denied_packets && routed_syn == routed_before_timeout && refused_syn >= 2 && sockets == 2 && connects == 2 && !host_queries && !invalid_network))
            std::cerr << "candidate totals checks=" << checks << " dns=" << dns_packets << " denied=" << denied_packets << " routed=" << routed_syn << '/' << routed_before_timeout << " refused=" << refused_syn << " sockets=" << sockets << " connects=" << connects << " host=" << host_queries << " invalid=" << invalid_network << '\n';
        require(checks == 22 && dns_packets == 16 && !denied_packets && routed_syn == routed_before_timeout && refused_syn >= 2 &&
                sockets == 2 && connects == 2 && !host_queries && !invalid_network, "candidate and outer boundary totals");
        std::cout << "PASS candidates checks=22 outer_sockets=2 host_queries=0 dns_packets=16\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
