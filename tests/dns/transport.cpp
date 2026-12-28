// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <condition_variable>
#include <future>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace { std::atomic<unsigned> sockets{}, connections{}, host_queries{}, invalid_network{}, inner_sends{}; unsigned expected_port{}; }
namespace {
struct InitializationGate {
    std::mutex mutex; std::condition_variable changed;
    bool requested{}, entered{}, released{}, expired{};
    void release() { std::lock_guard lock(mutex); released = true; requested = false; changed.notify_all(); }
} gate;
}
struct udp_pcb;
struct pbuf;
extern "C" std::int8_t __real_wgc_private_udp_send(udp_pcb*, pbuf*);
extern "C" std::int8_t __wrap_wgc_private_udp_send(udp_pcb* pcb, pbuf* bytes) {
    ++inner_sends;
    return __real_wgc_private_udp_send(pcb, bytes);
}
extern "C" udp_pcb* __real_wgc_private_udp_new_ip_type(std::uint8_t);
extern "C" udp_pcb* __wrap_wgc_private_udp_new_ip_type(std::uint8_t family) {
    {
        std::unique_lock lock(gate.mutex);
        if (gate.requested) {
            gate.entered = true; gate.changed.notify_all();
            if (!gate.changed.wait_for(lock, std::chrono::seconds(2), [] { return gate.released; })) gate.expired = true;
        }
    }
    return __real_wgc_private_udp_new_ip_type(family);
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    ++sockets;
    if (family != AF_INET || (type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_DGRAM || protocol != IPPROTO_UDP) ++invalid_network;
    return __real_socket(family, type, protocol);
}
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr* value, socklen_t size) {
    ++connections;
    if (size != sizeof(sockaddr_in) || value->sa_family != AF_INET ||
        ntohs(reinterpret_cast<const sockaddr_in*>(value)->sin_port) != expected_port ||
        ntohl(reinterpret_cast<const sockaddr_in*>(value)->sin_addr.s_addr) != 0x7f000001) ++invalid_network;
    return __real_connect(fd, value, size);
}
extern "C" int __wrap_getaddrinfo(const char*, const char*, const addrinfo*, addrinfo**) { ++host_queries; return EAI_FAIL; }
extern "C" hostent* __wrap_gethostbyname(const char*) { ++host_queries; return nullptr; }
extern "C" hostent* __wrap_gethostbyname2(const char*, int) { ++host_queries; return nullptr; }
namespace {
void require(bool value, const char* text) { if (!value) throw std::runtime_error(text); }
wgc_address address(unsigned family, unsigned last) {
    wgc_address a{}; a.family = family;
    if (family == 4) { a.octets[0] = 10; a.octets[1] = 77; a.octets[3] = static_cast<std::uint8_t>(last); }
    else { a.octets[0] = 0xfd; a.octets[1] = 0x77; a.octets[15] = static_cast<std::uint8_t>(last); }
    return a;
}
std::array<std::uint8_t, 32> key(std::string& text) {
    require(text.size() == 64, "synthetic input length"); std::array<std::uint8_t, 32> value{};
    for (std::size_t i = 0; i < 32; ++i) value[i] = static_cast<std::uint8_t>(std::stoul(text.substr(i * 2, 2), nullptr, 16));
    std::fill(text.begin(), text.end(), '\0'); return value;
}
}
int main() {
    try {
        std::string first, second; unsigned port;
        require(static_cast<bool>(std::cin >> first >> second >> port) && port > 0 && port <= 65535, "synthetic input");
        expected_port = port; auto private_key = key(first), peer_key = key(second);
        const std::array locals{address(4, 2), address(6, 2)};
        std::array<wgc_prefix, 3> prefixes{{{address(4, 1), 32}, {address(6, 1), 128}, {{4, {198, 18, 0, 0}}, 24}}};
        wgc_endpoint resolver{address(4, 1), 53, 0};
        wgc_config config{}; config.size = sizeof(config); config.version = WGC_ABI_VERSION;
        config.private_key = private_key.data(); config.private_key_size = 32; config.peer_key = peer_key.data(); config.peer_key_size = 32;
        config.local_addresses = locals.data(); config.local_address_count = locals.size();
        config.allowed_prefixes = prefixes.data(); config.allowed_prefix_count = prefixes.size();
        config.peer = {{4, {127, 0, 0, 1}}, static_cast<std::uint16_t>(port), 0}; config.mtu = 1420; config.resolver = &resolver;
        auto open = [&] {
            wgc_tunnel* raw{}; require(wgc_open(&config, &raw) == WGC_OK && raw, "tunnel open");
            return std::unique_ptr<wgc_tunnel, decltype(&wgc_release)>(raw, wgc_release);
        };
        auto tunnel = open();
        const auto unique = std::to_string(std::chrono::steady_clock::now().time_since_epoch().count());
        unsigned checks = 0;
        auto lookup = [&](const std::string& text, unsigned family, wgc_error expected, std::uint64_t budget = 3000000000) {
            std::array<wgc_address, 16> answers{}; std::memset(answers.data(), 0x5a, sizeof(answers)); const auto before = answers;
            std::size_t count = 99;
            const auto result = wgc_resolve(tunnel.get(), text.data(), text.size(), family, answers.data(), answers.size(), &count, budget);
            if (result != expected) throw std::runtime_error("resolver result actual=" + std::to_string(result) + " expected=" + std::to_string(expected));
            if (expected == WGC_OK) {
                const wgc_address expected_address = family == 4 ? wgc_address{4, {198, 18, 0, 9}} : address(6, 1);
                require(count == 1 && answers[0].family == expected_address.family &&
                        !std::memcmp(answers[0].octets, expected_address.octets, sizeof(expected_address.octets)), "complete exact address");
            } else require(!count && !std::memcmp(answers.data(), before.data(), sizeof(answers)), "failure output reset");
            ++checks;
        };
        auto name = [&](const char* kind) { return unique + "." + kind + ".dns.example.test."; };
        lookup(name("good"), 4, WGC_OK); lookup(name("good"), 6, WGC_OK);
        lookup(name("alias"), 4, WGC_OK); lookup(name("alias"), 6, WGC_OK);
        lookup(name("sender"), 4, WGC_OK);
        for (auto kind : {"short", "id", "question", "nx", "cycle"}) lookup(name(kind), 4, WGC_DNS);
        lookup(name("tc"), 4, WGC_TOO_LARGE);
        const auto start = std::chrono::steady_clock::now();
        lookup(name("timeout"), 4, WGC_TIMEOUT, 60000000);
        require(std::chrono::steady_clock::now() - start < std::chrono::seconds(1), "bounded timeout");
        const auto numeric_before = inner_sends.load();
        lookup("198.18.0.9", 4, WGC_OK, 0); lookup("fd77::1", 6, WGC_OK, 0);
        require(inner_sends.load() == numeric_before, "numeric literals generate zero inner UDP queries");
        lookup("bad..example", 4, WGC_INVALID); lookup("198.018.0.9", 4, WGC_INVALID);
        lookup(std::string("a\0b.example", 11), 4, WGC_INVALID);
        {
            const auto held_name = name("held");
            struct Pending {
                std::future<wgc_error> result;
                ~Pending() { gate.release(); if (result.valid()) result.wait(); }
            } pending;
            { std::lock_guard lock(gate.mutex); gate.requested = true; }
            pending.result = std::async(std::launch::async, [&] {
                wgc_address answer{}; std::size_t count = 99;
                const auto result = wgc_resolve(tunnel.get(), held_name.data(), held_name.size(), 4, &answer, 1, &count, 60000000);
                require(!count, "held initialization clears count"); return result;
            });
            { std::unique_lock lock(gate.mutex); require(gate.changed.wait_for(lock, std::chrono::seconds(1), [] { return gate.entered; }), "actual owner initialization hold"); }
            const auto ready = pending.result.wait_for(std::chrono::milliseconds(500)) == std::future_status::ready;
            // The held owner also retains its slot mutex. A second resolver
            // must respect its finite and zero deadlines while the owner is held.
            lookup(name("slot"), 4, WGC_TIMEOUT, 60000000);
            lookup(name("slotzero"), 4, WGC_TIMEOUT, 0);
            gate.release();
            const auto result = pending.result.get();
            { std::lock_guard lock(gate.mutex); require(!gate.expired, "held initialization cleanup"); }
            require(ready && result == WGC_TIMEOUT, "deadline includes initialization and cleanup"); ++checks;
        }
        {
            struct Flows {
                std::array<wgc_datagram*, 32> values{};
                ~Flows() { for (auto* value : values) wgc_udp_release(value); }
            } flows;
            const wgc_endpoint target{address(4, 1), 7007, 0};
            for (auto& value : flows.values) require(wgc_udp_open(tunnel.get(), &target, &value) == WGC_OK, "fill real UDP context quota");
            lookup(name("exhausted"), 4, WGC_RESOURCE);
        }
        require(wgc_close(tunnel.get()) == WGC_OK, "close resolver generation"); tunnel.reset();
        config.resolver = nullptr; tunnel = open();
        const auto absent_before = inner_sends.load();
        lookup(name("absent"), 4, WGC_DNS); lookup("198.18.0.9", 4, WGC_OK, 0);
        require(inner_sends.load() == absent_before && inner_sends == 12, "all inner sends classified and absent resolver sends none");
        require(wgc_close(tunnel.get()) == WGC_OK, "close no resolver");
        require(sockets == 2 && connections == 2 && !host_queries && !invalid_network, "outer boundary");
        std::cout << "PASS resolver checks=" << checks << " outer_sockets=2 host_queries=0 inner_sends=12 numeric_queries=0\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
