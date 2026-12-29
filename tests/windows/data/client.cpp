// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "wireguard_client.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using Clock = std::chrono::steady_clock;
constexpr std::uint64_t budget = 5000000000;
void require(bool value, const char* message) { if (!value) throw std::runtime_error(message); }
void wipe(void* memory, std::size_t size) {
    auto* p = static_cast<volatile unsigned char*>(memory);
    while (size--) *p++ = 0;
}
struct TunnelDrop { void operator()(wgc_tunnel* p) const { if (p) { (void)wgc_close(p); wgc_release(p); } } };
struct StreamDrop { void operator()(wgc_stream* p) const { if (p) { (void)wgc_stream_cancel(p); wgc_stream_release(p); } } };
struct FlowDrop { void operator()(wgc_datagram* p) const { if (p) { (void)wgc_udp_cancel(p); wgc_udp_release(p); } } };
using Tunnel = std::unique_ptr<wgc_tunnel, TunnelDrop>;
using Stream = std::unique_ptr<wgc_stream, StreamDrop>;
using Flow = std::unique_ptr<wgc_datagram, FlowDrop>;
wgc_address address(unsigned family, unsigned last, bool outer = false) {
    wgc_address value{}; value.family = family;
    if (family == WGC_IPV4) { value.octets[0] = outer ? 127 : 10; value.octets[1] = outer ? 0 : 77; value.octets[3] = static_cast<std::uint8_t>(last); }
    else { if (!outer) { value.octets[0] = 0xfd; value.octets[1] = 0x77; } value.octets[15] = static_cast<std::uint8_t>(last); }
    return value;
}
struct Profile {
    std::array<std::uint8_t, 32> private_key{}, peer_key{};
    std::array<wgc_address, 2> local{};
    std::array<wgc_prefix, 3> routes{};
    wgc_endpoint resolver{};
    wgc_config config{};
    ~Profile() { wipe(private_key.data(), private_key.size()); wipe(peer_key.data(), peer_key.size()); }
};
void key(std::array<std::uint8_t, 32>& output) {
    std::string text;
    require(static_cast<bool>(std::cin >> text) && text.size() == 64, "private input framing");
    struct Clear { std::string& value; ~Clear() { wipe(value.data(), value.size()); } } clear{text};
    for (std::size_t i = 0; i < output.size(); ++i) {
        unsigned value = 0;
        for (unsigned j = 0; j < 2; ++j) {
            const char c = text[i * 2 + j];
            require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'), "private input encoding");
            value = value * 16 + static_cast<unsigned>(c <= '9' ? c - '0' : c - 'a' + 10);
        }
        output[i] = static_cast<std::uint8_t>(value);
    }
}
Tunnel open(Profile& p, unsigned inner, unsigned outer, unsigned mtu, bool only) {
    key(p.private_key); key(p.peer_key);
    unsigned port{}; std::string trailing;
    require(static_cast<bool>(std::cin >> port) && port > 0 && port <= 65535 && !(std::cin >> trailing), "private input port");
    p.local = {address(WGC_IPV6, 2), address(WGC_IPV4, 2)};
    p.routes = {{{address(WGC_IPV6, 0), 64}, {address(WGC_IPV4, 0), 24}, {{WGC_IPV4, {198, 18, 0, 0}}, 24}}};
    p.resolver = {address(inner, 1), 53, 0};
    p.config.size = sizeof(p.config); p.config.version = WGC_ABI_VERSION;
    p.config.private_key = p.private_key.data(); p.config.private_key_size = 32;
    p.config.peer_key = p.peer_key.data(); p.config.peer_key_size = 32;
    p.config.local_addresses = p.local.data(); p.config.local_address_count = only ? 1 : 2;
    p.config.allowed_prefixes = p.routes.data(); p.config.allowed_prefix_count = only ? 1 : 3;
    p.config.resolver = &p.resolver; p.config.mtu = mtu;
    p.config.peer = {address(outer, 1, true), static_cast<std::uint16_t>(port), 0};
    const auto minimum = only || inner == WGC_IPV6 ? 1280U : 576U;
    // IPv4 MTUs below 1280 use an IPv4-only local source and routes.
    if (mtu < 1280) {
        p.config.local_addresses = p.local.data() + 1; p.config.local_address_count = 1;
        p.config.allowed_prefixes = p.routes.data() + 1; p.config.allowed_prefix_count = 2;
    }
    p.config.mtu = minimum - 1;
    require(wgc_config_validate(&p.config) == WGC_INVALID, "below-minimum MTU denied");
    p.config.mtu = mtu;
    wgc_tunnel* raw{};
    require(wgc_config_validate(&p.config) == WGC_OK && wgc_open(&p.config, &raw) == WGC_OK && raw, "complete SDK open");
    wipe(p.private_key.data(), p.private_key.size()); wipe(p.peer_key.data(), p.peer_key.size());
    return Tunnel(raw);
}
Stream dial(wgc_tunnel* tunnel, const wgc_endpoint& target) {
    wgc_stream* raw{}; require(wgc_dial(tunnel, &target, budget, &raw) == WGC_OK && raw, "numeric dial"); return Stream(raw);
}
Flow flow(wgc_tunnel* tunnel, const wgc_endpoint& target) {
    wgc_datagram* raw{}; require(wgc_udp_open(tunnel, &target, &raw) == WGC_OK && raw, "connected UDP open"); return Flow(raw);
}
std::vector<std::uint8_t> pattern(std::size_t size, unsigned inner, unsigned mtu) {
    std::vector<std::uint8_t> value(size);
    for (std::size_t i = 0; i < size; ++i) value[i] = static_cast<std::uint8_t>(i * 43 + inner + mtu);
    return value;
}
void write_all(wgc_stream* stream, const std::uint8_t* data, std::size_t size) {
    for (std::size_t at = 0; at < size;) {
        std::size_t count{}; require(wgc_write(stream, data + at, size - at, &count, budget) == WGC_OK && count && count <= size - at, "exact partial write ownership"); at += count;
    }
}
void read_all(wgc_stream* stream, std::uint8_t* data, std::size_t size) {
    for (std::size_t at = 0; at < size;) {
        std::size_t count{}; require(wgc_read(stream, data + at, size - at, &count, budget) == WGC_OK && count && count <= size - at, "exact TCP read"); at += count;
    }
}
void matrix(wgc_tunnel* tunnel, unsigned inner, unsigned mtu, bool only) {
    const wgc_endpoint target{address(inner, 1), 7007, 0};
    auto tcp = dial(tunnel, target);
    auto bytes = pattern(65536, inner, mtu), got = bytes;
    std::transform(bytes.begin(), bytes.end(), got.begin(), [](std::uint8_t c){ return static_cast<std::uint8_t>(c ^ 0xffU); });
    for (std::size_t at = 0; at < bytes.size(); at += 4096) {
        write_all(tcp.get(), bytes.data() + at, 4096);
        if (at + 4096 == bytes.size()) require(wgc_shutdown_write(tcp.get(), budget) == WGC_OK, "half-close queued behind tail");
        read_all(tcp.get(), got.data() + at, 4096);
    }
    require(bytes == got, "independent TCP byte echo");
    std::size_t count = 9;
    require(wgc_read(tcp.get(), got.data(), got.size(), &count, budget) == WGC_CLOSED && count == 0, "orderly EOF after exact tail");
    // Queue admission precedes close_requested in the SDK. A zero deadline
    // could correctly report TIMEOUT on a busy queue before observing FIN.
    const auto after_fin = wgc_write(tcp.get(), bytes.data(), 1, &count, budget);
    if (after_fin != WGC_CLOSED || count != 0) std::fprintf(stderr, "DIAG post-FIN status=%d count=%zu\n", after_fin, count);
    require(after_fin == WGC_CLOSED && count == 0, "half-close forbids new bytes");
    auto udp = flow(tunnel, target);
    wgc_endpoint source{};
    require(wgc_udp_send(udp.get(), nullptr, 0, budget) == WGC_OK && wgc_udp_recv(udp.get(), nullptr, 0, &count, &source, budget) == WGC_OK && count == 0, "empty whole datagram");
    const auto limit = mtu - (inner == WGC_IPV4 ? 28U : 48U);
    auto payload = pattern(limit + 1, inner, mtu);
    require(wgc_udp_send(udp.get(), payload.data(), limit + 1, budget) == WGC_TOO_LARGE, "MTU plus one rejected");
    require(wgc_udp_send(udp.get(), payload.data(), limit, budget) == WGC_OK, "MTU boundary send");
    std::transform(payload.begin(), payload.begin() + limit, got.begin(), [](std::uint8_t c){ return static_cast<std::uint8_t>(c ^ 0xffU); });
    require(wgc_udp_recv(udp.get(), got.data(), got.size(), &count, &source, budget) == WGC_OK && count == limit && std::equal(payload.begin(), payload.begin() + limit, got.begin()) && std::memcmp(&source, &target, sizeof(source)) == 0, "MTU whole bytes and exact sender");
    require(wgc_udp_recv(udp.get(), got.data(), got.size(), &count, &source, 50000000) == WGC_TIMEOUT && count == 0, "wrong sender rejected");
    require(wgc_udp_send(udp.get(), payload.data(), 101, budget) == WGC_OK, "short receive fixture send");
    std::fill(got.begin(), got.end(), std::uint8_t{0xa5}); source = target;
    require(wgc_udp_recv(udp.get(), got.data(), 7, &count, &source, budget) == WGC_TOO_LARGE && count == 101 && source.address.family == 0 && source.port == 0 && std::all_of(got.begin(), got.end(), [](auto c){return c == 0xa5;}), "short buffer consumes whole message without copying");
    require(wgc_udp_recv(udp.get(), got.data(), got.size(), &count, &source, 50000000) == WGC_TIMEOUT && count == 0, "short message consumed once");
    wgc_endpoint excluded{{WGC_IPV4, {203, 0, 113, 8}}, 7007, 0};
    wgc_stream* denied_tcp{}; wgc_datagram* denied_udp{};
    require(wgc_dial(tunnel, &excluded, budget, &denied_tcp) == WGC_DENIED && !denied_tcp && wgc_udp_open(tunnel, &excluded, &denied_udp) == WGC_DENIED && !denied_udp, "route denial before traffic");
    if (only) {
        excluded.address = address(WGC_IPV4, 1);
        require(wgc_dial(tunnel, &excluded, budget, &denied_tcp) == WGC_DENIED && !denied_tcp && wgc_udp_open(tunnel, &excluded, &denied_udp) == WGC_DENIED && !denied_udp, "omitted family denied");
    }
    std::puts("RESULT data tcp=65536 eof=1 half-close=1 udp-empty=1 udp-boundary=1 udp-short=1 sender-filter=1 denied=1");
}
void dns(wgc_tunnel* tunnel) {
    for (unsigned family : {WGC_IPV4, WGC_IPV6}) {
        for (const auto* kind : {"good", "sender", "alias", "short", "nx", "cycle", "tc", "denied", "two"}) {
            const std::string name = std::string("native.") + kind + ".dns.example.test.";
            std::array<wgc_address, 4> answer{}; std::memset(answer.data(), 0xa5, sizeof(answer)); const auto before = answer;
            std::size_t count = 99;
            const auto code = wgc_resolve(tunnel, name.data(), name.size(), family, answer.data(), std::string(kind) == "two" ? 1 : answer.size(), &count, budget);
            const std::string k(kind);
            const auto expected = k == "tc" || k == "two" ? WGC_TOO_LARGE : k == "denied" ? WGC_DENIED : k == "short" || k == "nx" || k == "cycle" ? WGC_DNS : WGC_OK;
            require(code == expected, "controlled inner DNS result");
            if (expected == WGC_OK) {
                const wgc_address wanted = family == WGC_IPV4 ? wgc_address{WGC_IPV4, {198, 18, 0, 9}} : address(WGC_IPV6, 1);
                require(count == 1 && std::memcmp(&answer[0], &wanted, sizeof(wanted)) == 0, "exact A/AAAA address bytes and count");
            }
            else require(count == 0 && std::memcmp(answer.data(), before.data(), sizeof(answer)) == 0, "failed DNS preserves answer storage");
        }
    }
    const std::string original = "native.alias.dns.example.test.";
    std::string mutable_name = original;
    wgc_stream* raw{}; require(wgc_dial_hostname(tunnel, mutable_name.data(), mutable_name.size(), WGC_IPV4, 7007, budget, &raw) == WGC_OK && raw, "hostname dial through alias");
    Stream named(raw); std::fill(mutable_name.begin(), mutable_name.end(), 'x');
    const char* retained{}; std::size_t size{};
    require(wgc_stream_server_name(raw, &retained, &size) == WGC_OK && retained && std::string(retained, size) == original, "original application TLS identity retained");
    auto bytes = pattern(4096, 4, 1420), got = bytes;
    std::transform(bytes.begin(), bytes.end(), got.begin(), [](std::uint8_t c){ return static_cast<std::uint8_t>(c ^ 0xffU); });
    write_all(raw, bytes.data(), bytes.size()); require(wgc_shutdown_write(raw, budget) == WGC_OK, "named half-close"); read_all(raw, got.data(), got.size()); require(bytes == got, "named bytes");
    const std::string denied = "native.denied.dns.example.test.";
    wgc_stream* refused{}; require(wgc_dial_hostname(tunnel, denied.data(), denied.size(), WGC_IPV4, 7007, budget, &refused) == WGC_DENIED && !refused, "DNS denied dial fails closed");
    std::puts("RESULT dns A=9 AAAA=9 malformed=3 sender=1 aliases=1 short-results=1 denied=1 original-identity=1");
}
void datagrams(wgc_tunnel* tunnel, unsigned inner) {
    const wgc_endpoint target{address(inner, 1), 7010, 0};
    auto tcp_target = target; tcp_target.port = 7007;
    auto tcp = dial(tunnel, tcp_target);
    auto bytes = pattern(4096, inner, 1420), got = bytes;
    std::transform(bytes.begin(), bytes.end(), got.begin(), [](std::uint8_t c){ return static_cast<std::uint8_t>(c ^ 0xffU); });
    write_all(tcp.get(), bytes.data(), bytes.size());
    require(wgc_shutdown_write(tcp.get(), budget) == WGC_OK, "TCP progresses beside UDP controls");
    auto udp = flow(tunnel, target);
    const std::array<std::uint8_t, 5> loss{{1, 0, 0, 0, 0}}, hold{{3, 0, 0, 0, 0}}, late{{4, 0, 0, 0, 0}};
    require(wgc_udp_send(udp.get(), loss.data(), loss.size(), budget) == WGC_OK, "loss control sent");
    for (const auto expected : std::array<std::uint8_t, 6>{{0, 1, 1, 3, 2, 255}}) {
        std::uint8_t value{}; std::size_t count{}; wgc_endpoint source{};
        require(wgc_udp_recv(udp.get(), &value, 1, &count, &source, budget) == WGC_OK && count == 1 && value == expected && std::memcmp(&source, &target, sizeof(source)) == 0, "loss duplication and reorder preserve whole messages");
    }
    std::uint8_t value{}; std::size_t count{}; wgc_endpoint source{};
    require(wgc_udp_recv(udp.get(), &value, 1, &count, &source, 50000000) == WGC_TIMEOUT && count == 0, "lost sequence never fabricated");
    require(wgc_udp_send(udp.get(), hold.data(), hold.size(), budget) == WGC_OK, "hold control sent");
    for (const auto expected : std::array<std::uint8_t, 2>{{0x30, 0x32}}) {
        require(wgc_udp_recv(udp.get(), &value, 1, &count, &source, budget) == WGC_OK && count == 1 && value == expected, "old connected tuple replies");
    }
    udp.reset();
    udp = flow(tunnel, target);
    require(wgc_udp_send(udp.get(), late.data(), late.size(), budget) == WGC_OK, "late reply control sent");
    require(wgc_udp_recv(udp.get(), &value, 1, &count, &source, budget) == WGC_OK && count == 1 && value == 0x40, "new tuple receives only its own reply");
    require(wgc_udp_recv(udp.get(), &value, 1, &count, &source, 50000000) == WGC_TIMEOUT && count == 0, "late old tuple rejected");
    read_all(tcp.get(), got.data(), got.size()); require(bytes == got, "concurrent TCP byte echo");
    std::puts("RESULT datagrams whole=6 loss=1 duplicated=1 reordered=1 late-isolated=1 concurrent-tcp=4096");
}
struct Waiter {
    wgc_stream* stream{}; wgc_datagram* datagram{};
    std::array<std::uint8_t, 8> bytes{};
    wgc_endpoint source{}; std::size_t count = 99; wgc_error result = WGC_INTERNAL;
    std::thread worker;
    ~Waiter() { if (stream) (void)wgc_stream_cancel(stream); if (datagram) (void)wgc_udp_cancel(datagram); if (worker.joinable()) worker.join(); }
    void run() {
        const auto end = Clock::now() + std::chrono::nanoseconds(budget);
        do {
            const auto remaining = std::chrono::duration_cast<std::chrono::nanoseconds>(end - Clock::now()).count();
            const auto timeout = remaining > 0 ? static_cast<std::uint64_t>(remaining) : 0;
            result = stream ? wgc_read(stream, bytes.data(), bytes.size(), &count, timeout) : wgc_udp_recv(datagram, bytes.data(), bytes.size(), &count, &source, timeout);
            // The observing zero-time call can briefly win admission. Retry
            // only that refusal, against the same original deadline. BUSY
            // never satisfies the observed-pending or canceled-result gates.
            if (result == WGC_BUSY && remaining > 0) std::this_thread::yield();
            else break;
        } while (true);
    }
};
void observed_wait(Waiter& waiter) {
    const auto end = Clock::now() + std::chrono::seconds(2);
    bool admitted = false;
    while (Clock::now() < end) {
        std::array<std::uint8_t, 8> scratch{}; std::size_t count{}; wgc_endpoint source{};
        const auto result = waiter.stream ? wgc_read(waiter.stream, scratch.data(), scratch.size(), &count, 0) : wgc_udp_recv(waiter.datagram, scratch.data(), scratch.size(), &count, &source, 0);
        if (result == WGC_BUSY) { admitted = true; break; }
        require(result == WGC_TIMEOUT, "wait admission observation");
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    require(admitted, "pending read admitted before interruption");
}
void pressure(wgc_tunnel* tunnel, unsigned inner, unsigned mtu, bool drop) {
    const wgc_endpoint target{address(inner, 1), static_cast<std::uint16_t>(drop ? 7007 : 7011), 0};
    if (drop) {
        auto udp = flow(tunnel, target);
        auto payload = pattern(mtu - (inner == 4 ? 28U : 48U), inner, mtu);
        std::size_t count = 9; wgc_endpoint source{};
        require(wgc_udp_send(udp.get(), payload.data(), payload.size(), budget) == WGC_OK, "blackhole UDP queue ownership");
        require(wgc_udp_recv(udp.get(), payload.data(), payload.size(), &count, &source, 100000000) == WGC_TIMEOUT && count == 0, "blackhole UDP finite deadline");
    }
    auto tcp = dial(tunnel, target);
    auto bytes = pattern(32768, inner, 1420);
    const auto end = Clock::now() + std::chrono::milliseconds(300);
    std::size_t accepted = 0; wgc_error result = WGC_OK;
    while (result == WGC_OK && accepted < 32U * 1024U * 1024U) {
        const auto remaining = std::chrono::duration_cast<std::chrono::nanoseconds>(end - Clock::now()).count();
        std::size_t count = 9;
        result = wgc_write(tcp.get(), bytes.data(), bytes.size(), &count, remaining > 0 ? static_cast<std::uint64_t>(remaining) : 0);
        require(result == WGC_OK ? count > 0 && count <= bytes.size() : count == 0, "pressure partial count");
        accepted += count;
    }
    require(result == WGC_TIMEOUT && accepted > 0 && Clock::now() < end + std::chrono::seconds(1), "bounded write under peer backpressure");
    std::size_t count{};
    require(wgc_read(tcp.get(), bytes.data(), bytes.size(), &count, 50000000) == WGC_TIMEOUT && count == 0, "finite silent read deadline");
    std::printf("RESULT pressure accepted=%zu timeout=1\n", accepted);
}
void interrupted(wgc_tunnel* tunnel, unsigned inner) {
    const wgc_endpoint target{address(inner, 1), 7011, 0};
    auto tcp = dial(tunnel, target);
    auto udp_target = target; udp_target.port = 7007;
    auto udp = flow(tunnel, udp_target);
    Waiter read; read.stream = tcp.get();
    read.worker = std::thread([&] { read.run(); });
    observed_wait(read);
    Waiter receive; receive.datagram = udp.get();
    receive.worker = std::thread([&] { receive.run(); });
    observed_wait(receive);
    const auto before = Clock::now();
    require(wgc_close(tunnel) == WGC_OK, "close interrupts admitted calls");
    read.worker.join(); receive.worker.join();
    require(read.result == WGC_CANCELED && receive.result == WGC_CANCELED && read.count == 0 && receive.count == 0 && Clock::now() - before < std::chrono::seconds(2), "both interrupted calls settled before close");
    std::puts("RESULT interrupted stream-admitted=1 udp-admitted=1 settled=2 close-bounded=1");
}
}
int main(int argc, char** argv) {
    try {
        require(argc == 7, "mode inner outer MTU only arguments");
        const std::string mode(argv[1]);
        const auto inner = static_cast<unsigned>(std::stoul(argv[2])), outer = static_cast<unsigned>(std::stoul(argv[3])), mtu = static_cast<unsigned>(std::stoul(argv[4]));
        const bool only = std::string(argv[5]) == "only";
        require(std::string(argv[6]) == "private-pipe" && (inner == 4 || inner == 6) && (outer == 4 || outer == 6), "fixture arguments");
        Profile profile; auto tunnel = open(profile, inner, outer, mtu, only);
        if (mode == "matrix") matrix(tunnel.get(), inner, mtu, only);
        else if (mode == "dns") dns(tunnel.get());
        else if (mode == "datagrams") datagrams(tunnel.get(), inner);
        else if (mode == "pressure" || mode == "path-drop") pressure(tunnel.get(), inner, mtu, mode == "path-drop");
        else if (mode == "interrupt") interrupted(tunnel.get(), inner);
        else require(false, "unknown data case");
        if (mode != "interrupt") {
            wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
            require(wgc_status(tunnel.get(), &status) == WGC_OK && status.authenticated && status.transmitted_bytes && status.received_bytes, "authenticated full SDK counters");
        }
        require(wgc_close(tunnel.get()) == WGC_OK, "complete SDK close");
        std::puts("RESULT sdk-data passed=1 failed=0 skipped=0"); return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "FAIL sdk-data %s\n", error.what()); return 1; }
}
