// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <atomic>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {
std::atomic<unsigned> sockets{}, connections{}, resolver_calls{}, invalid_network{};
unsigned expected_outer{}, expected_port{};
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    ++sockets;
    if (family != (expected_outer == 4 ? AF_INET : AF_INET6) ||
        (type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_DGRAM || protocol != IPPROTO_UDP) ++invalid_network;
    return __real_socket(family, type, protocol);
}
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr* value, socklen_t size) {
    ++connections;
    bool valid = false;
    if (expected_outer == 4 && size == sizeof(sockaddr_in) && value->sa_family == AF_INET) {
        const auto& endpoint = *reinterpret_cast<const sockaddr_in*>(value);
        valid = ntohs(endpoint.sin_port) == expected_port && ntohl(endpoint.sin_addr.s_addr) == 0x7f000001;
    } else if (expected_outer == 6 && size == sizeof(sockaddr_in6) && value->sa_family == AF_INET6) {
        const auto& endpoint = *reinterpret_cast<const sockaddr_in6*>(value);
        valid = ntohs(endpoint.sin6_port) == expected_port && IN6_IS_ADDR_LOOPBACK(&endpoint.sin6_addr);
    }
    if (!valid) ++invalid_network;
    return __real_connect(fd, value, size);
}
extern "C" int __wrap_getaddrinfo(const char*, const char*, const addrinfo*, addrinfo**) {
    ++resolver_calls; return EAI_FAIL;
}
extern "C" hostent* __wrap_gethostbyname(const char*) { ++resolver_calls; return nullptr; }
extern "C" hostent* __wrap_gethostbyname2(const char*, int) { ++resolver_calls; return nullptr; }

namespace {
void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
wgc_address address(unsigned family, unsigned last, bool outer = false) {
    wgc_address value{}; value.family = family;
    if (family == WGC_IPV4) {
        value.octets[0] = outer ? 127 : 10;
        value.octets[1] = outer ? 0 : 77;
        value.octets[3] = static_cast<std::uint8_t>(last);
    } else {
        if (!outer) { value.octets[0] = 0xfd; value.octets[1] = 0x77; }
        value.octets[15] = static_cast<std::uint8_t>(last);
    }
    return value;
}
std::array<std::uint8_t, 32> key(const std::string& text) {
    require(text.size() == 64, "synthetic input length");
    std::array<std::uint8_t, 32> result{};
    for (std::size_t i = 0; i < result.size(); ++i)
        result[i] = static_cast<std::uint8_t>(std::stoul(text.substr(i * 2, 2), nullptr, 16));
    return result;
}
}
int main(int argc, char** argv) {
    try {
        require(argc == 4, "inner outer profile arguments");
        const auto inner = static_cast<unsigned>(std::stoul(argv[1]));
        const auto outer = static_cast<unsigned>(std::stoul(argv[2]));
        expected_outer = outer;
        const bool only = std::string(argv[3]) == "only";
        std::string private_text, peer_text; unsigned port{};
        require(static_cast<bool>(std::cin >> private_text >> peer_text >> port) && port > 0 && port <= 65535, "synthetic input");
        expected_port = port;
        auto private_key = key(private_text), peer_key = key(peer_text);
        std::fill(private_text.begin(), private_text.end(), '\0');
        std::fill(peer_text.begin(), peer_text.end(), '\0');
        // Reverse address order proves selection is by family rather than index.
        const std::array locals{address(WGC_IPV6, 2), address(WGC_IPV4, 2)};
        const std::array<wgc_prefix, 2> prefixes{{{address(WGC_IPV6, 1), 128}, {address(WGC_IPV4, 1), 32}}};
        wgc_config config{}; config.size = sizeof(config); config.version = WGC_ABI_VERSION;
        config.private_key = private_key.data(); config.private_key_size = 32;
        config.peer_key = peer_key.data(); config.peer_key_size = 32;
        config.local_addresses = locals.data(); config.local_address_count = only ? 1 : 2;
        config.allowed_prefixes = prefixes.data(); config.allowed_prefix_count = only ? 1 : 2;
        config.mtu = 1420; config.peer = {address(outer, 1, true), static_cast<std::uint16_t>(port), 0};
        wgc_tunnel* raw{}; require(wgc_open(&config, &raw) == WGC_OK && raw, "static owner open");
        std::unique_ptr<wgc_tunnel, decltype(&wgc_release)> tunnel(raw, wgc_release);
        std::fill(private_key.begin(), private_key.end(), 0); std::fill(peer_key.begin(), peer_key.end(), 0);
        wgc_endpoint target{address(inner, 1), 7007, 0};
        constexpr std::uint64_t budget = 5000000000;
        wgc_stream* stream{};
        require(wgc_dial(raw, &target, budget, &stream) == WGC_OK && stream, "TCP dial");
        std::unique_ptr<wgc_stream, decltype(&wgc_stream_release)> tcp(stream, wgc_stream_release);
        std::array<std::uint8_t, 4096> payload{}, received{};
        for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 37 + inner);
        for (std::size_t offset = 0; offset < payload.size();) {
            std::size_t count{};
            require(wgc_write(stream, payload.data() + offset, payload.size() - offset, &count, budget) == WGC_OK && count, "TCP write");
            offset += count;
        }
        for (std::size_t offset = 0; offset < received.size();) {
            std::size_t count{};
            require(wgc_read(stream, received.data() + offset, received.size() - offset, &count, budget) == WGC_OK && count, "TCP read");
            offset += count;
        }
        require(received == payload, "TCP echo bytes");
        std::cout << "PASS TCP bytes=4096\n";
        wgc_datagram* datagram{};
        require(wgc_udp_open(raw, &target, &datagram) == WGC_OK && datagram, "UDP open");
        std::unique_ptr<wgc_datagram, decltype(&wgc_udp_release)> udp(datagram, wgc_udp_release);
        std::size_t count{}; wgc_endpoint source{};
        require(wgc_udp_send(datagram, payload.data(), 101, budget) == WGC_OK, "UDP send");
        // Replace the prior TCP echo with bytewise complements: every expected
        // UDP byte differs, so metadata alone cannot satisfy the comparison.
        for (std::size_t i = 0; i < received.size(); ++i)
            received[i] = static_cast<std::uint8_t>(payload[i] ^ 0xffU);
        require(wgc_udp_recv(datagram, received.data(), received.size(), &count, &source, budget) == WGC_OK &&
                count == 101 && std::equal(payload.begin(), payload.begin() + 101, received.begin()) &&
                std::memcmp(&source, &target, sizeof(source)) == 0, "UDP echo bytes and sender");
        require(wgc_udp_recv(datagram, received.data(), received.size(), &count, &source, 0) == WGC_TIMEOUT && !count, "wrong UDP source rejected");
        std::cout << "PASS UDP bytes=101 sender-filtered\n";
        auto excluded = target; excluded.address.octets[inner == WGC_IPV4 ? 3 : 15] = 9;
        wgc_stream* denied_tcp{}; wgc_datagram* denied_udp{};
        require(wgc_dial(raw, &excluded, budget, &denied_tcp) == WGC_DENIED && !denied_tcp, "excluded TCP prefix");
        require(wgc_udp_open(raw, &excluded, &denied_udp) == WGC_DENIED && !denied_udp, "excluded UDP prefix");
        std::cout << "PASS prefix-denied TCP UDP\n";
        if (only) {
            excluded.address = address(WGC_IPV4, 1);
            require(wgc_dial(raw, &excluded, budget, &denied_tcp) == WGC_DENIED && !denied_tcp, "missing IPv4 TCP");
            require(wgc_udp_open(raw, &excluded, &denied_udp) == WGC_DENIED && !denied_udp, "missing IPv4 UDP");
            std::cout << "PASS missing-family TCP UDP\n";
        }
        wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
        require(wgc_status(raw, &status) == WGC_OK && status.authenticated && status.transmitted_bytes && status.received_bytes, "authenticated byte counters");
        require(wgc_close(raw) == WGC_OK, "close dual-stack tunnel");
        require(sockets == 1 && connections == 1 && !resolver_calls && !invalid_network, "one pinned UDP socket and no host DNS");
        std::cout << "PASS authenticated-close\n";
        return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL " << error.what() << '\n'; return 1; }
}
