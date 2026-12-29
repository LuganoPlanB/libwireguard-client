// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#define NOMINMAX
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "internal/runtime.hpp"
#ifdef WGC_UDP_FAULT_CLIENT
#include "faults.hpp"
#endif
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

using namespace wgc;
using namespace wgc::platform;
namespace {
void check(bool value, const std::source_location& at = std::source_location::current()) {
    if (!value) throw std::runtime_error("assertion at line " + std::to_string(at.line()));
}
void require(Status value, Status expected = Status::ok,
             const std::source_location& at = std::source_location::current()) {
    if (value != expected) throw std::runtime_error("status at line " + std::to_string(at.line()) +
        ": actual=" + std::to_string(static_cast<int>(value)) + " expected=" + std::to_string(static_cast<int>(expected)));
}
struct Winsock {
    Winsock() { WSADATA data{}; check(::WSAStartup(MAKEWORD(2, 2), &data) == 0); }
    ~Winsock() { (void)::WSACleanup(); }
};
Endpoint loopback(bool ipv6, std::uint16_t port = 1) {
    Endpoint out{}; out.port = port;
    out.address.family = ipv6 ? AddressFamily::ipv6 : AddressFamily::ipv4;
    if (ipv6) out.address.octets[15] = std::byte{1};
    else { out.address.octets[0] = std::byte{127}; out.address.octets[3] = std::byte{1}; }
    return out;
}
struct Peer {
    SOCKET socket{INVALID_SOCKET};
    Endpoint endpoint{};
    explicit Peer(bool ipv6) {
        socket = ::WSASocketW(ipv6 ? AF_INET6 : AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
        check(socket != INVALID_SOCKET);
        try {
            sockaddr_storage storage{};
            int size{};
            if (ipv6) {
                sockaddr_in6 local{}; local.sin6_family = AF_INET6; local.sin6_addr.u.Byte[15] = 1;
                std::memcpy(&storage, &local, sizeof(local)); size = sizeof(local);
                const DWORD one = 1;
                check(::setsockopt(socket, IPPROTO_IPV6, IPV6_V6ONLY, reinterpret_cast<const char*>(&one), sizeof(one)) == 0);
            } else {
                sockaddr_in local{}; local.sin_family = AF_INET; local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                std::memcpy(&storage, &local, sizeof(local)); size = sizeof(local);
            }
            check(::bind(socket, reinterpret_cast<sockaddr*>(&storage), size) == 0);
            check(::getsockname(socket, reinterpret_cast<sockaddr*>(&storage), &size) == 0);
            endpoint = loopback(ipv6, ipv6 ? ntohs(reinterpret_cast<sockaddr_in6&>(storage).sin6_port)
                                         : ntohs(reinterpret_cast<sockaddr_in&>(storage).sin_port));
        } catch (...) { (void)::closesocket(socket); throw; }
    }
    ~Peer() { if (socket != INVALID_SOCKET) (void)::closesocket(socket); }
    Peer(const Peer&) = delete;
    Peer& operator=(const Peer&) = delete;
    bool readable(long microseconds = 2000000) const {
        fd_set read; FD_ZERO(&read); FD_SET(socket, &read);
        timeval duration{microseconds / 1000000, microseconds % 1000000};
        const auto result = ::select(0, &read, nullptr, nullptr, &duration);
        check(result != SOCKET_ERROR); return result != 0;
    }
    void send_payload(std::uint16_t port, std::span<const std::byte> bytes) const {
        sockaddr_storage target{}; int length{};
        if (endpoint.address.family == AddressFamily::ipv6) {
            sockaddr_in6 address{}; address.sin6_family = AF_INET6;
            address.sin6_addr.u.Byte[15] = 1; address.sin6_port = htons(port);
            std::memcpy(&target, &address, sizeof(address)); length = sizeof(address);
        } else {
            sockaddr_in address{}; address.sin_family = AF_INET;
            address.sin_addr.s_addr = htonl(INADDR_LOOPBACK); address.sin_port = htons(port);
            std::memcpy(&target, &address, sizeof(address)); length = sizeof(address);
        }
        const char empty{};
        check(::sendto(socket, bytes.empty() ? &empty : reinterpret_cast<const char*>(bytes.data()),
                       static_cast<int>(bytes.size()), 0, reinterpret_cast<const sockaddr*>(&target), length)
              == static_cast<int>(bytes.size()));
    }
    void send_to(std::uint16_t port, std::byte value) const { send_payload(port, {&value, 1}); }
    void expect(std::span<const std::byte> bytes, std::uint16_t port) const {
        check(readable());
        std::array<std::byte, maximum_datagram + 1> buffer{};
        sockaddr_storage source{}; int length = sizeof(source);
        const auto count = ::recvfrom(socket, reinterpret_cast<char*>(buffer.data()), static_cast<int>(buffer.size()),
                                      0, reinterpret_cast<sockaddr*>(&source), &length);
        check(count >= 0 && static_cast<std::size_t>(count) == bytes.size());
        check(std::equal(bytes.begin(), bytes.end(), buffer.begin()));
        check((source.ss_family == AF_INET ? ntohs(reinterpret_cast<sockaddr_in&>(source).sin_port)
                                          : ntohs(reinterpret_cast<sockaddr_in6&>(source).sin6_port)) == port);
    }
};
void exchange(Udp& udp, const Peer& peer, std::size_t length = 17) {
    std::vector<std::byte> bytes(length);
    for (std::size_t i = 0; i < bytes.size(); ++i) bytes[i] = static_cast<std::byte>(i % 251);
    std::uint16_t port{}; require(udp.local_port(port)); check(port != 0);
    require(udp.send(bytes)); peer.expect(bytes, port);
}
void family(bool ipv6) {
    Winsock application;
    Peer peer(ipv6), other(ipv6);
    Udp udp; require(udp.open(peer.endpoint)); exchange(udp, peer); exchange(udp, peer, maximum_datagram);
    require(udp.open(other.endpoint), Status::invalid_argument); exchange(udp, peer);
    check(!other.readable(20000));
    udp.close(); udp.close(); require(udp.open(other.endpoint)); exchange(udp, other);
}
void arguments() {
    Udp udp; std::uint16_t port = 7; require(udp.local_port(port), Status::closed); check(port == 0);
    require(udp.send({}), Status::closed);
    auto peer = loopback(false);
    peer.port = 0; require(udp.open(peer), Status::invalid_argument);
    peer = {}; peer.port = 1; require(udp.open(peer), Status::invalid_argument);
    peer = loopback(false); peer.address.octets[15] = std::byte{1}; require(udp.open(peer), Status::invalid_argument);
    peer = loopback(false); peer.address.family = static_cast<AddressFamily>(42); require(udp.open(peer), Status::invalid_argument);
    peer = loopback(true); peer.address.octets[0] = std::byte{0xfe}; peer.address.octets[1] = std::byte{0x80};
    require(udp.open(peer), Status::invalid_argument);
    peer = loopback(true); peer.address.octets[10] = peer.address.octets[11] = std::byte{0xff};
    require(udp.open(peer), Status::invalid_argument);
    Winsock application; Peer target(false); require(udp.open(target.endpoint));
    require(udp.send({}), Status::invalid_argument);
    std::array<std::byte, maximum_datagram + 1> large{}; require(udp.send(large), Status::invalid_argument);
    check(!target.readable(20000)); exchange(udp, target);
}
void ownership() {
    Winsock application; Peer target(false), unrelated(false);
    Udp first; require(first.open(target.endpoint));
    Udp moved(std::move(first)); std::uint16_t port{}; require(first.local_port(port), Status::closed);
    exchange(moved, target);
    Udp assigned; require(assigned.open(unrelated.endpoint)); assigned = std::move(moved);
    require(moved.local_port(port), Status::closed); exchange(assigned, target); assigned.close();
    // Both application sockets and its Winsock reference survive library cleanup.
    sockaddr_in destination{}; destination.sin_family = AF_INET;
    destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK); destination.sin_port = htons(target.endpoint.port);
    const std::array<std::byte, 1> marker{std::byte{19}};
    check(::sendto(unrelated.socket, reinterpret_cast<const char*>(marker.data()), 1, 0,
                   reinterpret_cast<const sockaddr*>(&destination), sizeof(destination)) == 1);
    target.expect(marker, unrelated.endpoint.port);
    Udp probe; require(probe.open(unrelated.endpoint)); exchange(probe, unrelated); probe.close();
    Peer fresh(false); Udp last; require(last.open(fresh.endpoint)); exchange(last, fresh);
}
void cycles() {
    Winsock application; Peer target(false);
    { Udp warm; require(warm.open(target.endpoint)); exchange(warm, target); }
    DWORD before{}, after{}; check(::GetProcessHandleCount(::GetCurrentProcess(), &before) != 0);
    for (unsigned i = 0; i < 250; ++i) {
        { Udp udp; require(udp.open(target.endpoint)); exchange(udp, target); udp.close(); udp.close(); }
        check(::GetProcessHandleCount(::GetCurrentProcess(), &after) != 0); check(before == after);
    }
    std::printf("HANDLES before=%lu after=%lu cycles=250 inflight=0\n", before, after);
}
Deadline after(std::uint64_t duration = 2000000000ULL) {
    Clock clock; require(clock.initialize()); Deadline now{}; require(clock.now(now));
    return {now.nanoseconds + duration};
}
void receive_family(bool ipv6) {
    Winsock application; Peer target(ipv6), other(ipv6); Udp udp;
    Cancellation cancel; require(cancel.initialize()); require(udp.open(target.endpoint));
    std::uint16_t port{}; require(udp.local_port(port));
    std::vector<std::byte> expected(maximum_datagram), buffer(maximum_datagram, std::byte{99});
    for (std::size_t i = 0; i < expected.size(); ++i) expected[i] = static_cast<std::byte>(i % 251);
    other.send_to(port, std::byte{11}); target.send_payload(port, expected);
    std::size_t count{42}; require(udp.receive(buffer, count, after(), cancel));
    check(count == expected.size() && buffer == expected);
    require(udp.receive(buffer, count, {}, cancel), Status::timed_out); check(count == 0);
    // Complete readiness takes precedence over an already expired deadline.
    target.send_to(port, std::byte{22});
    require(udp.receive(buffer, count, {}, cancel)); check(count == 1 && buffer[0] == std::byte{22});
    target.send_to(port, std::byte{33}); cancel.request();
    require(udp.receive(buffer, count, {}, cancel), Status::cancelled); check(count == 0);
}
void receive_frames() {
    Winsock application;
    for (bool ipv6 : {false, true}) {
        Peer target(ipv6); Udp udp; require(udp.open(target.endpoint)); Cancellation cancel; require(cancel.initialize());
        std::uint16_t port{}; require(udp.local_port(port));
        std::array<std::byte, 8> buffer{}; buffer.fill(std::byte{77}); const auto before = buffer;
        std::size_t count{42};
        target.send_payload(port, {}); require(udp.receive(buffer, count, after(), cancel), Status::invalid_datagram);
        check(count == 0 && buffer == before);
        std::array<std::byte, 9> long_frame{}; target.send_payload(port, long_frame);
        require(udp.receive(buffer, count, after(), cancel), Status::buffer_too_small);
        check(count == long_frame.size() && buffer == before);
        require(udp.receive(buffer, count, {}, cancel), Status::timed_out); check(count == 0 && buffer == before);
        if (ipv6) {
            // IPv6 permits payloads above our portable 65,507-byte cap.
            for (const auto size : {maximum_datagram + 1, std::size_t{65527}}) {
                std::vector<std::byte> too_large(size); target.send_payload(port, too_large);
                require(udp.receive(buffer, count, after(), cancel), Status::invalid_datagram);
                check(count == 0 && buffer == before);
            }
        }
        target.send_to(port, std::byte{44}); require(udp.receive(buffer, count, after(), cancel));
        check(count == 1 && buffer[0] == std::byte{44});
    }
}
void receive_arguments() {
    std::array<std::byte, 4> buffer{}; std::size_t count{42}; Udp udp; Cancellation cancel;
    require(udp.receive(buffer, count, {}, cancel), Status::closed); check(count == 0);
    Winsock application; Peer target(false); require(udp.open(target.endpoint));
    require(udp.receive(buffer, count, {}, cancel), Status::invalid_argument); check(count == 0);
    require(cancel.initialize()); require(udp.receive({}, count, {}, cancel), Status::invalid_argument); check(count == 0);
    Udp moved(std::move(udp)); require(udp.receive(buffer, count, {}, cancel), Status::closed); check(count == 0);
    moved.close(); require(moved.receive(buffer, count, {}, cancel), Status::closed); check(count == 0);
}
void receive_deadlines() {
    Winsock application; Peer target(false); Udp udp; require(udp.open(target.endpoint));
    Cancellation cancel; require(cancel.initialize()); std::array<std::byte, 4> buffer{}; std::size_t count{};
    Clock clock; require(clock.initialize());
    for (const auto duration : {1ULL, 1000001ULL, 18000000ULL}) {
        const auto deadline = after(duration); require(udp.receive(buffer, count, deadline, cancel), Status::timed_out);
        Deadline finish{}; require(clock.now(finish)); check(finish.nanoseconds >= deadline.nanoseconds);
        check(finish.nanoseconds - deadline.nanoseconds < 1000000000ULL && count == 0);
        std::printf("DEADLINE duration_ns=%llu lateness_ns=%llu\n", duration,
                    static_cast<unsigned long long>(finish.nanoseconds - deadline.nanoseconds));
    }
}
void icmp_error() {
    Winsock application; Endpoint closed{};
    { Peer temporary(false); closed = temporary.endpoint; }
    Udp udp; require(udp.open(closed)); Cancellation cancel; require(cancel.initialize());
    std::array<std::byte, 4> buffer{std::byte{55}}; const auto before = buffer;
    require(udp.send(buffer)); std::size_t count{42};
    require(udp.receive(buffer, count, after(), cancel), Status::system_error);
    check(count == 0 && buffer == before); udp.close(); udp.close();
}
#ifdef WGC_UDP_FAULT_CLIENT
void balanced() {
    check(faults::startups == faults::cleanups && faults::sockets == faults::closes);
    check(!faults::inherited && !faults::overlapped);
}
void startup_faults() {
    Udp udp; faults::allocation = true; require(udp.open(loopback(false)), Status::exhausted); balanced();
    faults::step = faults::Step::startup; require(udp.open(loopback(false)), Status::exhausted); balanced();
    faults::step = faults::Step::version; require(udp.open(loopback(false)), Status::system_error); balanced();
    require(udp.open(loopback(false))); udp.close(); balanced();
}
void acquisition_faults() {
    Winsock application; Peer target(true);
    for (const auto step : {faults::Step::socket, faults::Step::options, faults::Step::nonblocking,
                            faults::Step::bind, faults::Step::connect, faults::Step::name, faults::Step::zero_port,
                            faults::Step::select_event}) {
        Udp udp; faults::step = step;
        require(udp.open(target.endpoint), step == faults::Step::zero_port ? Status::system_error : Status::exhausted);
        std::uint16_t port{42}; require(udp.local_port(port), Status::closed); check(port == 0); balanced();
        require(udp.open(target.endpoint)); exchange(udp, target); udp.close(); balanced();
    }
    Udp udp; faults::step = faults::Step::bind; faults::code = WSAEACCES;
    require(udp.open(target.endpoint), Status::denied); balanced();
    faults::create_error = ERROR_NOT_ENOUGH_MEMORY; require(udp.open(target.endpoint), Status::exhausted); balanced();
    require(udp.open(target.endpoint)); udp.close(); balanced();
}
void send_faults() {
    Winsock application; Peer target(false); Udp udp; require(udp.open(target.endpoint));
    const std::array<std::byte, 3> bytes{std::byte{1}, std::byte{2}, std::byte{3}};
    for (const auto& pair : {std::pair{WSAEWOULDBLOCK, Status::exhausted}, {WSAENOBUFS, Status::exhausted},
                             {WSAEINVAL, Status::invalid_argument}, {WSAEACCES, Status::denied},
                             {WSAENOTSOCK, Status::closed}, {WSAECONNRESET, Status::system_error}}) {
        faults::code = pair.first; faults::step = faults::Step::send;
        require(udp.send(bytes), pair.second); check(!target.readable(1000));
    }
    faults::short_send = true; require(udp.send(bytes), Status::system_error); check(!target.readable(1000));
    const auto attempts = faults::sends.load();
    require(udp.send({}), Status::invalid_argument);
    std::array<std::byte, maximum_datagram + 1> large{}; require(udp.send(large), Status::invalid_argument);
    check(attempts == faults::sends.load());
    faults::code = WSAEINTR; faults::step = faults::Step::send;
    exchange(udp, target); check(faults::sends == attempts + 2);
    udp.close(); balanced();
}
void peer_filter() {
    Winsock application;
    for (bool ipv6 : {false, true}) {
        Peer selected(ipv6), other(ipv6); Udp udp; require(udp.open(selected.endpoint));
        const auto socket = faults::last_socket.load(); check(socket != INVALID_SOCKET);
        std::uint16_t port{}; require(udp.local_port(port));
        auto ready = [&](long usec) {
            fd_set read; FD_ZERO(&read); FD_SET(socket, &read);
            timeval interval{usec / 1000000, usec % 1000000};
            const auto result = ::select(0, &read, nullptr, nullptr, &interval);
            check(result != SOCKET_ERROR); return result != 0;
        };
        // Test-only socket observation exercises kernel tuple filtering before
        // the private receive API is introduced in the next milestone.
        other.send_to(port, std::byte{11}); check(!ready(50000));
        selected.send_to(port, std::byte{22}); check(ready(2000000));
        char value{}; check(::recv(socket, &value, 1, 0) == 1 && value == 22);
        check(!ready(10000)); udp.close(); balanced();
    }
}
void receive_faults() {
    Winsock application; Peer target(false); Udp udp; require(udp.open(target.endpoint));
    Cancellation cancel; require(cancel.initialize());
    std::array<std::byte, 8> buffer{}; buffer.fill(std::byte{66}); const auto before = buffer; std::size_t count{42};
    for (const auto& pair : {std::pair{WSAEINVAL, Status::invalid_argument}, {WSAEACCES, Status::denied},
                             {WSAENOTSOCK, Status::closed}, {WSAENOBUFS, Status::exhausted},
                             {WSAECONNRESET, Status::system_error}}) {
        const auto calls = faults::receives.load(); faults::code = pair.first; faults::step = faults::Step::receive;
        require(udp.receive(buffer, count, {UINT64_MAX}, cancel), pair.second);
        check(count == 0 && buffer == before && faults::receives == calls + 1);
    }
    for (const auto step : {faults::Step::enum_event, faults::Step::receive}) {
        faults::code = WSAEINVAL; faults::step = step;
        require(udp.receive(buffer, count, {UINT64_MAX}, cancel), Status::invalid_argument);
        check(count == 0 && buffer == before);
    }
    faults::read_error = WSAECONNRESET;
    require(udp.receive(buffer, count, {UINT64_MAX}, cancel), Status::system_error); check(count == 0 && buffer == before);
    faults::wait_error = ERROR_ACCESS_DENIED;
    require(udp.receive(buffer, count, {UINT64_MAX}, cancel), Status::denied); check(count == 0 && buffer == before);
    faults::clock_error = true;
    require(udp.receive(buffer, count, {UINT64_MAX}, cancel), Status::system_error); check(count == 0 && buffer == before);
    faults::code = WSAEINTR; faults::step = faults::Step::receive;
    const auto expired = after(1); require(udp.receive(buffer, count, expired, cancel), Status::timed_out);
    check(count == 0 && buffer == before);
    std::uint16_t port{}; require(udp.local_port(port));
    target.send_to(port, std::byte{11}); faults::truncated = true;
    require(udp.receive(buffer, count, after(), cancel), Status::invalid_datagram); check(count == 0 && buffer == before);
    // Consume a real datagram with an injected wrong source, then accept the
    // next matching datagram without publishing the discarded bytes.
    target.send_to(port, std::byte{22}); target.send_to(port, std::byte{33}); faults::off_source = true;
    require(udp.receive(buffer, count, after(), cancel)); check(count == 1 && buffer[0] == std::byte{33});
    udp.close(); balanced();
}
#endif
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    try {
        const std::string_view name(argv[1]);
        if (name == "ipv4") family(false);
        else if (name == "ipv6") family(true);
        else if (name == "arguments") arguments();
        else if (name == "ownership") ownership();
        else if (name == "cycles") cycles();
        else if (name == "receive_ipv4") receive_family(false);
        else if (name == "receive_ipv6") receive_family(true);
        else if (name == "receive_frames") receive_frames();
        else if (name == "receive_arguments") receive_arguments();
        else if (name == "receive_deadlines") receive_deadlines();
        else if (name == "icmp_error") icmp_error();
#ifdef WGC_UDP_FAULT_CLIENT
        else if (name == "startup_faults") startup_faults();
        else if (name == "acquisition_faults") acquisition_faults();
        else if (name == "send_faults") send_faults();
        else if (name == "peer_filter") peer_filter();
        else if (name == "receive_faults") receive_faults();
#endif
        else return 2;
        std::printf("PASS %s\n", argv[1]); return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "FAIL %s: %s\n", argv[1], error.what()); return 1; }
}
