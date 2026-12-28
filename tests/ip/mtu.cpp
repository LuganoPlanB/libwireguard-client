// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/engine.hpp"
#include "internal/runtime.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

namespace {
using namespace std::chrono_literals;
unsigned inner{}, outer{}, mtu{}, port{};
std::atomic<unsigned> sockets{}, connects{}, invalid_network{}, resolver{}, packets{}, max_inner{}, max_udp{}, max_tcp{}, offered_mss{};
std::atomic<unsigned> invalid_packet{};
thread_local bool observe_wait{};
std::atomic<bool> wait_seen{};
void maximum(std::atomic<unsigned>& value, unsigned size) {
    auto old = value.load(); while (old < size && !value.compare_exchange_weak(old, size)) {}
}
unsigned octet(std::span<const std::byte> bytes, std::size_t n) { return std::to_integer<unsigned>(bytes[n]); }
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
wgc_address address(unsigned family, unsigned last, bool host = false) {
    wgc_address value{}; value.family = family;
    if (family == 4) { value.octets[0] = host ? 127 : 10; value.octets[1] = host ? 0 : 77; value.octets[3] = last; }
    else { if (!host) { value.octets[0] = 0xfd; value.octets[1] = 0x77; } value.octets[15] = last; }
    return value;
}
std::array<std::uint8_t, 32> key(const std::string& text) {
    require(text.size() == 64, "synthetic input length"); std::array<std::uint8_t, 32> value{};
    for (unsigned i = 0; i < 32; ++i) value[i] = std::stoul(text.substr(i * 2, 2), nullptr, 16);
    return value;
}
using Clock = std::chrono::steady_clock;
std::uint64_t remaining(Clock::time_point end) {
    const auto now = Clock::now();
    return now >= end ? 0 : static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(end - now).count());
}
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    ++sockets;
    if (family != (outer == 4 ? AF_INET : AF_INET6) ||
        (type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_DGRAM || protocol != IPPROTO_UDP) ++invalid_network;
    return __real_socket(family, type, protocol);
}
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr* value, socklen_t size) {
    ++connects; bool valid{};
    if (outer == 4 && size == sizeof(sockaddr_in) && value->sa_family == AF_INET) {
        const auto& ep = *reinterpret_cast<const sockaddr_in*>(value);
        valid = ntohs(ep.sin_port) == port && ntohl(ep.sin_addr.s_addr) == 0x7f000001;
    } else if (outer == 6 && size == sizeof(sockaddr_in6) && value->sa_family == AF_INET6) {
        const auto& ep = *reinterpret_cast<const sockaddr_in6*>(value);
        valid = ntohs(ep.sin6_port) == port && IN6_IS_ADDR_LOOPBACK(&ep.sin6_addr);
    }
    if (!valid) ++invalid_network;
    return __real_connect(fd, value, size);
}
extern "C" int __wrap_getaddrinfo(const char*, const char*, const addrinfo*, addrinfo**) { ++resolver; return EAI_FAIL; }
extern "C" hostent* __wrap_gethostbyname(const char*) { ++resolver; return nullptr; }
extern "C" hostent* __wrap_gethostbyname2(const char*, int) { ++resolver; return nullptr; }
extern "C" wgc::Status __real__ZN3wgc6Engine6submitENS_6PacketE(wgc::Engine*, wgc::Packet) noexcept;
extern "C" wgc::Status __wrap__ZN3wgc6Engine6submitENS_6PacketE(wgc::Engine* self, wgc::Packet packet) noexcept {
    const auto bytes = packet.bytes(); const auto size = static_cast<unsigned>(bytes.size());
    unsigned udp{}, data{}, mss{};
    bool is_udp{};
    if (size >= (inner == 4 ? 20U : 40U) && (octet(bytes, 0) >> 4) == inner) {
        const auto header = inner == 4 ? (octet(bytes, 0) & 15) * 4 : 40U;
        const auto protocol = octet(bytes, inner == 4 ? 9 : 6);
        if (size > mtu) ++invalid_packet;
        if (protocol == 17 && size >= header + 8) { is_udp = true; udp = size - header - 8; }
        if (protocol == 6 && size >= header + 20) {
            const auto tcp = (octet(bytes, header + 12) >> 4) * 4;
            if (size >= header + tcp) data = size - header - tcp;
            if (octet(bytes, header + 13) & 2) {
                for (unsigned n = header + 20; n < header + tcp;) {
                    const auto kind = octet(bytes, n);
                    if (!kind) break;
                    if (kind == 1) { ++n; continue; }
                    if (n + 2 > size) break;
                    const auto length = octet(bytes, n + 1);
                    if (length < 2 || n + length > size) break;
                    if (kind == 2 && length == 4) mss = (octet(bytes, n + 2) << 8) | octet(bytes, n + 3);
                    n += length;
                }
            }
        }
    } else ++invalid_packet;
    const auto result = __real__ZN3wgc6Engine6submitENS_6PacketE(self, std::move(packet));
    if (result == wgc::Status::ok) {
        maximum(max_inner, size); ++packets;
        if (is_udp) maximum(max_udp, udp);
        maximum(max_tcp, data);
        if (mss) offered_mss = mss;
    }
    return result;
}
extern "C" wgc::Status __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(wgc::platform::Event*, wgc::Deadline, const wgc::platform::Cancellation&) noexcept;
extern "C" wgc::Status __wrap__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(wgc::platform::Event* event, wgc::Deadline deadline, const wgc::platform::Cancellation& cancel) noexcept {
    if (observe_wait) wait_seen = true;
    return __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(event, deadline, cancel);
}
int main(int argc, char** argv) {
    try {
        require(argc == 5, "inner outer mtu mode");
        inner = std::stoul(argv[1]); outer = std::stoul(argv[2]); mtu = std::stoul(argv[3]);
        const bool blackhole = std::string(argv[4]) == "blackhole";
        std::string a, b; require(static_cast<bool>(std::cin >> a >> b >> port), "synthetic input");
        auto private_key = key(a), peer_key = key(b); std::fill(a.begin(), a.end(), 0); std::fill(b.begin(), b.end(), 0);
        const auto local = address(inner, 2); const wgc_prefix allowed{address(inner, 1), inner == 4 ? 32U : 128U};
        wgc_config config{}; config.size = sizeof(config); config.version = WGC_ABI_VERSION;
        config.private_key = private_key.data(); config.private_key_size = 32; config.peer_key = peer_key.data(); config.peer_key_size = 32;
        config.local_addresses = &local; config.local_address_count = 1; config.allowed_prefixes = &allowed; config.allowed_prefix_count = 1;
        config.peer = {address(outer, 1, true), static_cast<std::uint16_t>(port), 0}; config.mtu = inner == 4 ? 575 : 1279;
        require(wgc_config_validate(&config) == WGC_INVALID, "family minimum MTU enforced");
        config.mtu = mtu; require(wgc_config_validate(&config) == WGC_OK, "supported MTU validated");
        wgc_tunnel* raw{}; require(wgc_open(&config, &raw) == WGC_OK && raw, "MTU owner open");
        std::unique_ptr<wgc_tunnel, decltype(&wgc_release)> tunnel(raw, wgc_release);
        std::fill(private_key.begin(), private_key.end(), 0); std::fill(peer_key.begin(), peer_key.end(), 0);
        const wgc_endpoint target{address(inner, 1), 7007, 0};
        wgc_stream* stream{}; require(wgc_dial(raw, &target, 5000000000, &stream) == WGC_OK && stream, "TCP handshake through constrained path");
        std::unique_ptr<wgc_stream, decltype(&wgc_stream_release)> tcp(stream, wgc_stream_release);
        wgc_datagram* flow{}; require(wgc_udp_open(raw, &target, &flow) == WGC_OK && flow, "UDP open");
        std::unique_ptr<wgc_datagram, decltype(&wgc_udp_release)> udp(flow, wgc_udp_release);
        const unsigned limit = mtu - (inner == 4 ? 28 : 48);
        std::vector<std::uint8_t> payload(65536), received(65536);
        for (unsigned i = 0; i < payload.size(); ++i) payload[i] = static_cast<std::uint8_t>(i * 43 + inner + mtu);
        std::size_t count{}; wgc_endpoint source{};
        std::cout << "PASS family-minimum-and-handshake\n";
        if (!blackhole) {
            const auto end = Clock::now() + 10s;
            // Alternating chunks avoid turning this into a write-backpressure test.
            for (std::size_t offset = 0; offset < payload.size();) {
                std::size_t written{}; const auto chunk = std::min<std::size_t>(4096, payload.size() - offset);
                while (written < chunk) {
                    require(wgc_write(stream, payload.data() + offset + written, chunk - written, &count, remaining(end)) == WGC_OK && count, "large stream write");
                    written += count;
                }
                std::size_t read{};
                while (read < chunk) {
                    require(wgc_read(stream, received.data() + offset + read, chunk - read, &count, remaining(end)) == WGC_OK && count, "large stream read");
                    read += count;
                }
                offset += chunk;
            }
            require(received == payload, "large stream byte comparison");
            require(wgc_shutdown_write(stream, remaining(end)) == WGC_OK, "large stream FIN");
            require(wgc_read(stream, received.data(), 1, &count, remaining(end)) == WGC_CLOSED && !count, "peer EOF after complete receipt");
            std::cout << "PASS large-stream bytes=65536 remaining_ns=" << remaining(end) << '\n';
            require(wgc_udp_send(flow, nullptr, 0, 3000000000) == WGC_OK, "empty UDP send");
            require(wgc_udp_recv(flow, nullptr, 0, &count, &source, 3000000000) == WGC_OK && !count &&
                    std::memcmp(&source, &target, sizeof(source)) == 0, "empty UDP echo");
            std::cout << "PASS empty-UDP\n";
            std::fill(received.begin(), received.end(), 0xa5);
            require(wgc_udp_send(flow, payload.data(), limit, 3000000000) == WGC_OK, "boundary UDP send");
            require(wgc_udp_recv(flow, received.data(), received.size(), &count, &source, 3000000000) == WGC_OK &&
                    count == limit && std::equal(payload.begin(), payload.begin() + limit, received.begin()) &&
                    std::memcmp(&source, &target, sizeof(source)) == 0, "boundary UDP bytes/sender");
            std::cout << "PASS boundary-UDP bytes=" << limit << '\n';
        } else {
            const auto start = Clock::now();
            require(wgc_udp_send(flow, payload.data(), limit, 3000000000) == WGC_OK, "blackhole UDP accepted");
            require(wgc_udp_recv(flow, received.data(), received.size(), &count, &source, 200000000) == WGC_TIMEOUT && !count, "filtered ICMP UDP timeout");
            require(Clock::now() - start < 1s, "bounded UDP deadline");
            std::cout << "PASS blackhole-UDP-timeout elapsed_ms="
                      << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - start).count() << " budget_ms=200\n";
            const auto write_start = Clock::now(); const auto end = write_start + 250ms; std::size_t accepted{}; wgc_error result{};
            while (remaining(end)) {
                result = wgc_write(stream, payload.data(), payload.size(), &count, remaining(end));
                if (result != WGC_OK) break;
                accepted += count;
            }
            require(result == WGC_TIMEOUT && !count && accepted && Clock::now() < end + 1s, "bounded write under blackhole backpressure");
            std::cout << "PASS blackhole-write-timeout accepted=" << accepted << " elapsed_ms="
                      << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - write_start).count() << " budget_ms=250\n";
            const auto read_start = Clock::now();
            require(wgc_read(stream, received.data(), received.size(), &count, 200000000) == WGC_TIMEOUT && !count &&
                    Clock::now() - read_start < 1s, "filtered ICMP stream read timeout");
            std::cout << "PASS blackhole-read-timeout elapsed_ms="
                      << std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - read_start).count() << " budget_ms=200\n";
        }
        require(wgc_udp_send(flow, payload.data(), limit + 1, 0) == WGC_TOO_LARGE, "MTU boundary plus one rejected");
        std::cout << "PASS oversize-rejected\n";
        wgc_error pending_result{};
        std::jthread pending;
        if (blackhole) {
            pending = std::jthread([&] { observe_wait = true; std::size_t n{}; wgc_endpoint sender{};
                pending_result = wgc_udp_recv(flow, received.data(), received.size(), &n, &sender, 5000000000); });
            const auto end = Clock::now() + 1s;
            while (!wait_seen && Clock::now() < end) std::this_thread::sleep_for(1ms);
        }
        const auto closing = Clock::now(); const auto closed = wgc_close(raw);
        if (pending.joinable()) pending.join();
        const auto close_ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - closing).count();
        require(closed == WGC_OK && close_ms < 1000, "bounded close");
        if (blackhole) require(wait_seen && (pending_result == WGC_CANCELED || pending_result == WGC_CLOSED), "observed blocked receive released and settled");
        const auto expected_mss = std::min(1360U, mtu - (inner == 4 ? 40 : 60));
        require(packets && !invalid_packet && max_inner <= mtu && max_udp == limit && offered_mss == expected_mss &&
                max_tcp && max_tcp <= expected_mss, "observed IP sizes and family-derived MSS");
        std::cout << "PASS packet-bounds mss=" << offered_mss << " inner_max=" << max_inner << " tcp_data_max=" << max_tcp
                  << " udp_max=" << max_udp << " packets=" << packets << '\n';
        require(sockets == 1 && connects == 1 && !resolver && !invalid_network, "one pinned UDP socket and no DNS");
        std::cout << "PASS close-settled close_ms=" << close_ms << " wait_seen=" << wait_seen << '\n';
        return 0;
    } catch (const std::exception& error) { std::cerr << "FAIL " << error.what() << '\n'; return 1; }
}
