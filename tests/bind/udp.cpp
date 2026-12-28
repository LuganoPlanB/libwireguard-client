// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "bind.hpp"
#include "vendor_driver.h"
#include "../platform/contract_cases.hpp"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <vector>
#include <unistd.h>

using namespace wgc;
using namespace wgc::platform;
using wgc::test::expect;
using wgc::test::require;
namespace {
std::atomic<int> fault{}, interrupts{}, client_fd{-1};
std::atomic<int> send_calls{}, send_budget{-1}, send_error{}, cancel_after_send{-1};
std::atomic<int> source_mutation{}, mutated_receipts{}, valid_before_mutation{};
std::atomic<unsigned> native_error_site{}, native_error_attempts{};
Bind* batch_cancel_owner{};
thread_local bool trace_production{};
struct ProductionTrace {
    std::atomic<unsigned> sockets{}, connects{}, sends{}, receives{}, forbidden{}, resolvers{};
    Endpoint peer{};
    int descriptor{-1};
    void reset() { sockets = 0; connects = 0; sends = 0; receives = 0; forbidden = 0; resolvers = 0; }
} trace;
struct TraceScope {
    bool previous{trace_production};
    TraceScope() { trace_production = true; }
    ~TraceScope() { trace_production = previous; }
};
bool traced_destination(const sockaddr* address, socklen_t size) {
    if (trace.peer.address.family == AddressFamily::ipv4) {
        if (size != sizeof(sockaddr_in) || address->sa_family != AF_INET) return false;
        const auto& value = *reinterpret_cast<const sockaddr_in*>(address);
        return ntohs(value.sin_port) == trace.peer.port && std::memcmp(&value.sin_addr, trace.peer.address.octets.data(), 4) == 0;
    }
    if (size != sizeof(sockaddr_in6) || address->sa_family != AF_INET6) return false;
    const auto& value = *reinterpret_cast<const sockaddr_in6*>(address);
    return ntohs(value.sin6_port) == trace.peer.port && value.sin6_scope_id == 0 &&
        std::memcmp(&value.sin6_addr, trace.peer.address.octets.data(), 16) == 0;
}
std::mutex observed_mutex;
std::condition_variable observed_changed;
unsigned polls{};
bool take(int value) { int expected = value; return fault.compare_exchange_strong(expected, 0); }
bool native_error(unsigned site) {
    if (!trace_production || native_error_site != site) return false;
    const unsigned attempt = ++native_error_attempts;
    // Bound a buggy retry loop too: after four EINVAL returns, force a distinct
    // terminal error so the regression reports its extra attempts rather than hangs.
    errno = attempt <= 4 ? EINVAL : EBADF;
    return true;
}
Deadline later(std::uint64_t ns = 1000000000) {
    Clock clock; expect(clock.initialize(), Status::ok, "clock");
    Deadline now; expect(clock.now(now), Status::ok, "now"); now.nanoseconds += ns; return now;
}
std::size_t descriptors() {
    auto* directory = ::opendir("/proc/self/fd"); require(directory, "fd inventory");
    std::size_t count{};
    while (::readdir(directory)) ++count;
    ::closedir(directory); return count;
}
struct Peer {
    int fd{-1};
    Endpoint endpoint{};
    sockaddr_storage remote{};
    socklen_t remote_size{sizeof(remote)};
    explicit Peer(bool ipv6) {
        const int family = ipv6 ? AF_INET6 : AF_INET;
        fd = ::socket(family, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        require(fd >= 0, "loopback peer socket");
        sockaddr_storage local{};
        socklen_t size{};
        if (ipv6) {
            sockaddr_in6 value{}; value.sin6_family = AF_INET6; value.sin6_addr = in6addr_loopback;
            std::memcpy(&local, &value, sizeof(value)); size = sizeof(value);
            endpoint.address.family = AddressFamily::ipv6; endpoint.address.octets[15] = std::byte{1};
        } else {
            sockaddr_in value{}; value.sin_family = AF_INET; value.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            std::memcpy(&local, &value, sizeof(value)); size = sizeof(value);
            endpoint.address.octets[0] = std::byte{127}; endpoint.address.octets[3] = std::byte{1};
        }
        if (::bind(fd, reinterpret_cast<sockaddr*>(&local), size) ||
            ::getsockname(fd, reinterpret_cast<sockaddr*>(&local), &size)) {
            ::close(fd); fd = -1; throw std::runtime_error("peer bind/name");
        }
        endpoint.port = ipv6 ? ntohs(reinterpret_cast<sockaddr_in6&>(local).sin6_port)
                             : ntohs(reinterpret_cast<sockaddr_in&>(local).sin_port);
    }
    ~Peer() { if (fd >= 0) ::close(fd); }
    void accept(std::span<const std::byte> expected) {
        pollfd ready{fd, POLLIN, 0}; require(::poll(&ready, 1, 1000) == 1, "peer arrival deadline");
        std::array<std::byte, 128> bytes{};
        const auto size = ::recvfrom(fd, bytes.data(), bytes.size(), 0, reinterpret_cast<sockaddr*>(&remote), &remote_size);
        require(size == static_cast<ssize_t>(expected.size()) &&
            std::equal(expected.begin(), expected.end(), bytes.begin()), "peer complete payload");
    }
    void reply(std::span<const std::byte> bytes) {
        require(::sendto(fd, bytes.data(), bytes.size(), 0, reinterpret_cast<sockaddr*>(&remote), remote_size) ==
            static_cast<ssize_t>(bytes.size()), "peer reply");
    }
};
struct Receive {
    Udp& udp;
    Cancellation cancel;
    std::thread worker;
    Status result{Status::system_error};
    std::size_t count{99};
    std::array<std::byte, 64> bytes{};
    explicit Receive(Udp& socket) : udp(socket) {
        expect(cancel.initialize(), Status::ok, "cancel initialize");
        std::lock_guard lock(observed_mutex); polls = 0;
    }
    void start() { worker = std::thread([this] { result = udp.receive(bytes, count, later(), cancel); }); }
    void await() {
        std::unique_lock lock(observed_mutex);
        require(observed_changed.wait_for(lock, std::chrono::seconds(2), [] { return polls != 0; }), "receiver entered poll");
    }
    void finish() { cancel.request(); cancel.request(); if (worker.joinable()) worker.join(); }
    ~Receive() { finish(); }
};
constexpr std::array payload{std::byte{1}, std::byte{3}, std::byte{5}, std::byte{7}, std::byte{9}};
void exchange(bool ipv6) {
    const auto baseline = descriptors();
    {
        Peer peer(ipv6);
        Udp udp;
        expect(udp.open(peer.endpoint), Status::ok, "UDP open");
        const int fd = client_fd;
        require((::fcntl(fd, F_GETFD) & FD_CLOEXEC) && (::fcntl(fd, F_GETFL) & O_NONBLOCK), "socket descriptor flags");
        if (ipv6) { int one{}; socklen_t size = sizeof(one);
            require(!::getsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &one, &size) && one == 1, "IPv6-only socket"); }
        std::uint16_t port{}; expect(udp.local_port(port), Status::ok, "ephemeral port query"); require(port, "nonzero ephemeral port");
        expect(udp.open(peer.endpoint), Status::invalid_argument, "occupied owner preserved");
        expect(udp.send(payload), Status::ok, "send payload"); peer.accept(payload);
        Cancellation cancel; expect(cancel.initialize(), Status::ok, "cancel init");
        std::array<std::byte, 16> buffer{}; buffer.fill(std::byte{0xa5});
        const auto untouched = buffer;
        std::size_t count{};
        peer.reply(payload);
        expect(udp.receive(std::span(buffer).first(2), count, later(), cancel), Status::buffer_too_small, "short receive");
        require(count == payload.size() && buffer == untouched, "truncated buffer unchanged and required size");
        expect(udp.receive(buffer, count, {}, cancel), Status::timed_out, "short datagram consumed");
        peer.reply({}); expect(udp.receive(buffer, count, later(), cancel), Status::invalid_datagram, "empty frame dropped");
        if (ipv6) {
            std::vector<std::byte> oversized(maximum_datagram + 20); // IPv6 UDP maximum; exceeds staging.
            peer.reply(oversized);
            expect(udp.receive(buffer, count, later(), cancel), Status::invalid_datagram, "oversize IPv6 datagram discarded");
            require(count == 0 && buffer == untouched, "oversize bytes unpublished");
        }
        peer.reply(payload); fault = 8;
        expect(udp.receive(buffer, count, later(), cancel), Status::invalid_datagram, "native truncation flag rejected");
        require(count == 0 && buffer == untouched, "native truncation unpublished");
        peer.reply(payload);
        expect(udp.receive(buffer, count, {}, cancel), Status::ok, "ready data wins over expiry");
        require(count == payload.size() && std::equal(payload.begin(), payload.end(), buffer.begin()), "complete receive");
        peer.reply(payload); cancel.request();
        expect(udp.receive(buffer, count, later(), cancel), Status::cancelled, "cancellation wins readiness"); require(count == 0, "cancel clears count");
        Udp moved(std::move(udp)); expect(udp.send(payload), Status::closed, "moved source closed");
        moved.close(); moved.close(); expect(moved.local_port(port), Status::closed, "closed port"); require(port == 0, "closed port reset");
    }
    require(descriptors() == baseline, "exchange descriptor leak");
}
void faults() {
    Peer peer(false);
    const auto baseline = descriptors();
    for (const int step : {1, 2, 3, 5}) {
        Udp udp; fault = step;
        expect(udp.open(peer.endpoint), step == 1 ? Status::exhausted : Status::denied, "partial acquisition failure");
        require(descriptors() == baseline, "partial acquisition leaked");
        expect(udp.open(peer.endpoint), Status::ok, "retry after failed open");
    }
    { Peer peer6(true); Udp udp; fault = 4;
      expect(udp.open(peer6.endpoint), Status::denied, "IPv6-only option failure"); }
    Udp udp; expect(udp.open(peer.endpoint), Status::ok, "fault I/O open");
    fault = 6; expect(udp.send(payload), Status::exhausted, "transient send pressure");
    fault = 7; expect(udp.send(payload), Status::system_error, "short native send rejected");
    fault = 9; expect(udp.send(payload), Status::closed, "lost socket send");
    Cancellation cancel; expect(cancel.initialize(), Status::ok, "cancel init");
    std::array<std::byte, 8> bytes{}; std::size_t count = 99; fault = 10;
    expect(udp.receive(bytes, count, later(), cancel), Status::closed, "lost socket receive"); require(count == 0, "lost count reset");
}
void cancellation(unsigned cycles) {
    Peer peer(false); const auto baseline = descriptors();
    for (unsigned i = 0; i < cycles; ++i) {
        Udp udp; expect(udp.open(peer.endpoint), Status::ok, "cycle open");
        {
            Receive receiver(udp); receiver.start(); receiver.await();
            const auto before = std::chrono::steady_clock::now(); receiver.finish();
            require(std::chrono::steady_clock::now() - before < std::chrono::seconds(1), "bounded cancel wake");
            expect(receiver.result, Status::cancelled, "blocked UDP cancellation"); require(receiver.count == 0, "cancel count");
        }
        udp.close(); udp.close(); require(descriptors() == baseline, "cycle descriptor leak");
    }
}
void interrupted() {
    Peer peer(false); Udp udp; expect(udp.open(peer.endpoint), Status::ok, "interrupted open");
    Cancellation cancel; expect(cancel.initialize(), Status::ok, "cancel init");
    std::array<std::byte, 8> bytes{}; std::size_t count{};
    const auto deadline = later(20000000); interrupts = 3;
    expect(udp.receive(bytes, count, deadline, cancel), Status::timed_out, "interrupted deadline");
    require(interrupts == 0, "interruption injection executed");
    Clock clock; expect(clock.initialize(), Status::ok, "clock"); Deadline now;
    expect(clock.now(now), Status::ok, "clock read"); require(now.nanoseconds >= deadline.nanoseconds, "not early timeout");
}
void vendor(bool ipv6) {
    const auto baseline = descriptors();
    {
        Peer peer(ipv6); Bind bind; expect(bind.open(peer.endpoint), Status::ok, "preopen bind");
        const auto* ops = bind.vendor_ops(); require(ops, "vendor table");
        require(driver_open(ops, 0) > 0 && driver_open(ops, 1) < 0 && driver_controls(ops), "vendor open/control callbacks");
        wgc_bind_endpoint destination{}; destination.family = ipv6 ? 6 : 4; destination.port = peer.endpoint.port;
        std::memcpy(destination.address, peer.endpoint.address.octets.data(), 16);
        auto bytes = payload;
        require(driver_send(ops, reinterpret_cast<uint8_t*>(bytes.data()), bytes.size(), &destination) == 0, "vendor send"); peer.accept(payload);
        peer.reply(payload);
        std::array<uint8_t, 64> incoming{}; int size = incoming.size(); wgc_bind_endpoint source{};
        require(driver_receive(ops, incoming.data(), &size, &source) == 1, "vendor receive and fully zeroed endpoint");
        require(size == static_cast<int>(payload.size()) && source.port == destination.port && source.family == destination.family &&
            std::memcmp(source.address, destination.address, 16) == 0, "vendor source tuple");
        std::thread worker;
        { std::lock_guard lock(observed_mutex); polls = 0; }
        int result{};
        struct Cleanup { Bind& bind; std::thread& worker; ~Cleanup() { bind.cancel(); if (worker.joinable()) worker.join(); } } cleanup{bind, worker};
        worker = std::thread([&] { int capacity = incoming.size(); result = driver_receive(ops, incoming.data(), &capacity, &source); });
        { std::unique_lock lock(observed_mutex);
          require(observed_changed.wait_for(lock, std::chrono::seconds(2), [] { return polls != 0; }), "vendor blocked recv"); }
        driver_cancel(ops); driver_cancel(ops); worker.join(); require(result < 0, "vendor cancel woke recv");
        require(driver_open(ops, 0) < 0 && driver_send(ops, reinterpret_cast<uint8_t*>(bytes.data()), bytes.size(), &destination) < 0, "cancel sticky");
        driver_close(ops); driver_close(ops); bind.close(); bind.close();
    }
    require(descriptors() == baseline, "vendor descriptor leak");
}
void batches(bool ipv6) {
    Peer peer(ipv6);
    const auto baseline = descriptors();
    wgc_bind_endpoint destination{};
    destination.family = ipv6 ? 6 : 4; destination.port = peer.endpoint.port;
    std::memcpy(destination.address, peer.endpoint.address.octets.data(), 16);
    std::array<std::uint8_t, WGC_BIND_MAX_TX_BATCH + 1> values{};
    std::array<std::uint8_t*, WGC_BIND_MAX_TX_BATCH + 1> buffers{};
    std::array<int, WGC_BIND_MAX_TX_BATCH + 1> sizes{};
    for (std::size_t i = 0; i < values.size(); ++i) {
        values[i] = static_cast<std::uint8_t>(i); buffers[i] = &values[i]; sizes[i] = 1;
    }
    const auto arrival = [&](unsigned i) {
        const std::array expected{static_cast<std::byte>(values[i])}; peer.accept(expected);
    };
    const auto no_arrival = [&] { pollfd ready{peer.fd, POLLIN, 0}; require(::poll(&ready, 1, 0) == 0, "no extra batch datagram"); };
    {
        Bind bind; expect(bind.open(peer.endpoint), Status::ok, "batch bind open"); const auto* ops = bind.vendor_ops();
        const auto send = [&](int count) { return driver_send_batch(ops, buffers.data(), sizes.data(), count, &destination); };
        const auto before = send_calls.load();
        for (int count : {-1, 0, WGC_BIND_MAX_TX_BATCH + 1}) require(send(count) < 0, "batch count boundary");
        buffers[2] = nullptr; require(send(3) < 0, "late null rejected"); buffers[2] = &values[2];
        sizes[2] = 0; require(send(3) < 0, "late empty rejected");
        sizes[2] = static_cast<int>(maximum_datagram + 1); require(send(3) < 0, "late oversized rejected"); sizes[2] = 1;
        require(send_calls == before, "whole batch validation before OS attempts"); no_arrival();
        require(send(3) == 0, "three datagram batch"); for (unsigned i = 0; i < 3; ++i) arrival(i); no_arrival();
        require(send(WGC_BIND_MAX_TX_BATCH) == 0, "pinned engine maximum batch");
        for (unsigned i = 0; i < WGC_BIND_MAX_TX_BATCH; ++i) arrival(i);
        no_arrival();
        send_budget = 1; send_error = EAGAIN;
        const auto pressure_before = send_calls.load();
        require(send(3) < 0 && send_calls == pressure_before + 2, "transient second send stops suffix without retry");
        arrival(0); no_arrival(); expect(bind.status(), Status::ok, "pressure does not permanently fail bind");
        require(send(1) == 0, "later independent request after pressure"); arrival(0); no_arrival();
        batch_cancel_owner = &bind; cancel_after_send = 1;
        const auto cancel_before = send_calls.load();
        require(send(3) < 0 && send_calls == cancel_before + 1, "cancellation checked between datagrams");
        batch_cancel_owner = nullptr;
        arrival(0); no_arrival(); require(send(1) < 0, "batch cancellation sticky");
        bind.close();
    }
    {
        Bind bind; expect(bind.open(peer.endpoint), Status::ok, "permanent batch open");
        const auto* ops = bind.vendor_ops(); send_budget = 1; send_error = EBADF;
        const auto before = send_calls.load();
        require(driver_send_batch(ops, buffers.data(), sizes.data(), 3, &destination) < 0 && send_calls == before + 2,
            "permanent second send stops suffix");
        arrival(0); no_arrival(); expect(bind.status(), Status::closed, "permanent error latched");
        require(driver_send_batch(ops, buffers.data(), sizes.data(), 1, &destination) < 0 && send_calls == before + 2,
            "permanent failure prevents later OS send");
        bind.close();
    }
    require(descriptors() == baseline, "batch descriptor leak");
}
void endpoints(bool ipv6) {
    Peer pinned(ipv6), other(ipv6);
    const auto baseline = descriptors();
    // Positive controls intercept forbidden operations without forwarding them.
    { TraceScope scope; addrinfo* answer{};
      require(::getaddrinfo("synthetic.invalid", nullptr, nullptr, &answer) == EAI_FAIL, "resolver guard control");
      require(::socket(AF_INET, SOCK_STREAM, 0) < 0, "TCP guard control"); }
    require(trace.resolvers == 1 && trace.forbidden == 2, "positive interception counts");
    trace.reset(); trace.peer = pinned.endpoint;
    Bind bind;
    { TraceScope scope; expect(bind.open(pinned.endpoint), Status::ok, "pinned bind open"); }
    const auto* ops = bind.vendor_ops();
    wgc_bind_endpoint destination{}; destination.family = ipv6 ? 6 : 4; destination.port = pinned.endpoint.port;
    std::memcpy(destination.address, pinned.endpoint.address.octets.data(), 16);
    auto bytes = payload;
    unsigned callback_attempts{}, rejected{}, pinned_arrivals{}, other_arrivals{};
    const auto send = [&](const wgc_bind_endpoint& peer) {
        ++callback_attempts;
        TraceScope scope;
        const int result = driver_send(ops, reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size(), &peer);
        if (result < 0) ++rejected;
        return result;
    };
    require(send(destination) == 0, "pinned output"); pinned.accept(payload); ++pinned_arrivals;
    auto changed = destination; changed.port = other.endpoint.port;
    require(send(changed) < 0, "engine changed endpoint port rejected");
    changed = destination; changed.address[ipv6 ? 15 : 3] = 2;
    require(send(changed) < 0, "engine changed endpoint address rejected");
    changed = destination; changed.family = ipv6 ? 4 : 6;
    std::memset(changed.address, 0, 16); changed.address[ipv6 ? 0 : 15] = ipv6 ? 127 : 1;
    if (ipv6) changed.address[3] = 1;
    require(send(changed) < 0, "engine changed endpoint family rejected");
    changed = destination; changed.port = 0;
    require(send(changed) < 0, "engine zero endpoint port rejected");
    changed = destination; changed.family = 0;
    require(send(changed) < 0, "engine unknown family rejected");
    require(trace.sends == 1 && trace.sockets == 1 && trace.connects == 1, "rejected requests make no OS attempt or new connection");
    pollfd other_ready{other.fd, POLLIN, 0};
    if (::poll(&other_ready, 1, 0) == 1) ++other_arrivals;
    require(other_arrivals == 0, "off-peer received no output");
    // Off-peer datagrams target the actual client's ephemeral tuple.
    other.remote = pinned.remote; other.remote_size = pinned.remote_size;
    std::array<std::uint8_t, 64> incoming{}; incoming.fill(0xa5);
    wgc_bind_endpoint source{}; int result{}, size = incoming.size();
    std::thread worker;
    std::mutex done_mutex; std::condition_variable done_changed; bool done{};
    struct Cleanup { Bind& bind; std::thread& worker; ~Cleanup() { bind.cancel(); if (worker.joinable()) worker.join(); } } cleanup{bind, worker};
    { std::lock_guard lock(observed_mutex); polls = 0; }
    worker = std::thread([&] {
        { TraceScope scope; result = driver_receive(ops, incoming.data(), &size, &source); }
        { std::lock_guard lock(done_mutex); done = true; } done_changed.notify_all();
    });
    { std::unique_lock lock(observed_mutex);
      require(observed_changed.wait_for(lock, std::chrono::seconds(2), [] { return polls != 0; }), "pin receiver blocked"); }
    const std::array hostile{std::byte{0xee}, std::byte{0xff}};
    for (unsigned i = 0; i < 10; ++i) other.reply(hostile);
    { std::unique_lock lock(done_mutex);
      require(!done_changed.wait_for(lock, std::chrono::milliseconds(30), [&] { return done; }), "off-peer source not delivered"); }
    pinned.reply(payload);
    { std::unique_lock lock(done_mutex);
      require(done_changed.wait_for(lock, std::chrono::seconds(2), [&] { return done; }), "pinned receive deadline"); }
    worker.join();
    require(result == 1 && size == static_cast<int>(payload.size()) &&
        std::memcmp(incoming.data(), payload.data(), payload.size()) == 0 && source.port == destination.port &&
        source.family == destination.family && std::memcmp(source.address, destination.address, 16) == 0,
        "only pinned source and complete payload published");
    require(send(destination) == 0, "pin unchanged after hostile requests/source"); pinned.accept(payload); ++pinned_arrivals;
    require(callback_attempts == 7 && rejected == 5 && pinned_arrivals == 2 && other_arrivals == 0 && trace.sends == 2,
        "exact callback/rejection/OS/arrival counts");
    require(trace.sockets == 1 && trace.connects == 1 && trace.forbidden == 0 && trace.resolvers == 0,
        "one UDP connection, no alternate transport or resolver");
    bind.cancel(); bind.close();
    require(descriptors() == baseline, "endpoint descriptor leak");
    std::cout << "callbacks=7 rejected=5 os_sends=2 pinned_arrivals=2 other_arrivals=0 hostile_rx=10 delivered_rx=1 sockets=1 resolver=0\n";
}
void socket_loss(bool ipv6) {
    Peer peer(ipv6); const auto baseline = descriptors();
    for (bool receive_loss : {false, true}) {
        trace.reset(); trace.peer = peer.endpoint;
        Bind bind; { TraceScope scope; expect(bind.open(peer.endpoint), Status::ok, "loss bind open"); }
        const auto* ops = bind.vendor_ops();
        wgc_bind_endpoint destination{}; destination.family = ipv6 ? 6 : 4; destination.port = peer.endpoint.port;
        std::memcpy(destination.address, peer.endpoint.address.octets.data(), 16);
        auto bytes = payload;
        { TraceScope scope; require(driver_send(ops, reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size(), &destination) == 0, "pre-loss send"); }
        peer.accept(payload);
        // Shutdown invalidates transport without releasing/reusing its owned fd.
        require(::shutdown(trace.descriptor, SHUT_RDWR) == 0, "actual socket shutdown");
        std::array<std::uint8_t, 16> incoming{}; incoming.fill(0xa5); const auto unchanged = incoming;
        int size = incoming.size(); wgc_bind_endpoint source{};
        const auto before = std::chrono::steady_clock::now();
        if (receive_loss) {
            TraceScope scope; require(driver_receive(ops, incoming.data(), &size, &source) < 0, "receive socket loss");
            require(incoming == unchanged && size == 0, "loss publishes no receive bytes");
        } else {
            TraceScope scope; require(driver_send(ops, reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size(), &destination) < 0, "send socket loss");
        }
        require(std::chrono::steady_clock::now() - before < std::chrono::seconds(1), "bounded loss completion");
        require(bind.status() != Status::ok, "loss latched");
        const auto attempted = trace.sends.load();
        { TraceScope scope;
          require(driver_open(ops, 0) < 0 && driver_send(ops, reinterpret_cast<std::uint8_t*>(bytes.data()), bytes.size(), &destination) < 0,
              "loss prevents reopen or send"); }
        pollfd ready{peer.fd, POLLIN, 0}; require(::poll(&ready, 1, 0) == 0, "no post-loss arrivals");
        require(trace.sends == attempted && trace.sockets == 1 && trace.connects == 1 && trace.forbidden == 0 && trace.resolvers == 0,
            "loss never reopens socket, retries, or resolves");
        driver_close(ops); bind.close();
        require(descriptors() == baseline, "loss descriptor leak");
    }
}
void source_fields(bool ipv6) {
    Peer peer(ipv6); const auto baseline = descriptors();
    trace.reset(); trace.peer = peer.endpoint;
    {
        Udp udp;
        { TraceScope scope; expect(udp.open(peer.endpoint), Status::ok, "source-fields open"); }
        { TraceScope scope; expect(udp.send(payload), Status::ok, "source-fields initial send"); }
        peer.accept(payload);
        Cancellation cancel; expect(cancel.initialize(), Status::ok, "source-fields cancellation");
        const int fields = ipv6 ? 5 : 4;
        for (int field = 1; field <= fields; ++field) {
            std::array<std::byte, 16> incoming{}; incoming.fill(std::byte{0xa5}); const auto unchanged = incoming;
            std::size_t count = 99;
            peer.reply(payload); source_mutation = field;
            const auto deadline = later(20000000);
            { TraceScope scope;
              expect(udp.receive(incoming, count, deadline, cancel), Status::timed_out, "changed source metadata rejected"); }
            require(source_mutation == 0 && mutated_receipts == field && valid_before_mutation == field,
                "actual valid receipt independently mutated once");
            require(count == 0 && incoming == unchanged, "rejected source never publishes bytes or count");
            peer.reply(payload);
            { TraceScope scope; expect(udp.receive(incoming, count, later(), cancel), Status::ok, "valid source works after rejection"); }
            require(count == payload.size() && std::equal(payload.begin(), payload.end(), incoming.begin()), "valid source complete payload");
        }
        require(trace.sockets == 1 && trace.connects == 1 && trace.forbidden == 0 && trace.resolvers == 0,
            "source checks preserve single transport");
        std::cout << "source_fields=" << fields << " actual_valid_receipts_mutated=" << mutated_receipts
                  << " rejected_without_publication=" << fields << " valid_recoveries=" << fields << '\n';
    }
    require(descriptors() == baseline, "source-fields descriptor leak");
}
void receive_errors(bool ipv6) {
    Peer peer(ipv6); const auto baseline = descriptors();
    for (unsigned site : {1U, 2U, 3U}) {
        trace.reset(); trace.peer = peer.endpoint;
        Bind bind; { TraceScope scope; expect(bind.open(peer.endpoint), Status::ok, "error bind open"); }
        const auto* ops = bind.vendor_ops();
        wgc_bind_endpoint destination{}; destination.family = ipv6 ? 6 : 4; destination.port = peer.endpoint.port;
        std::memcpy(destination.address, peer.endpoint.address.octets.data(), 16);
        std::array<std::uint8_t, 16> incoming{}; incoming.fill(0xa5); const auto unchanged = incoming;
        int size = incoming.size(); wgc_bind_endpoint source{};
        native_error_attempts = 0; native_error_site = site;
        const auto before = std::chrono::steady_clock::now();
        int result;
        { TraceScope scope; result = driver_receive(ops, incoming.data(), &size, &source); }
        native_error_site = 0;
        std::cout << "native_error_site=" << site << " native_attempts=" << native_error_attempts << '\n';
        require(result < 0 && native_error_attempts == 1, "native EINVAL is terminal without retry");
        require(std::chrono::steady_clock::now() - before < std::chrono::seconds(1), "bounded native error return");
        require(incoming == unchanged && size == 0, "native error publishes no bytes/count");
        expect(bind.status(), Status::invalid_argument, "native EINVAL cause latched");
        const auto receives_before = trace.receives.load(); const auto sends_before = trace.sends.load();
        { TraceScope scope;
          size = incoming.size(); require(driver_receive(ops, incoming.data(), &size, &source) < 0, "native failure cancels later receive");
          require(driver_send(ops, incoming.data(), 1, &destination) < 0, "native failure cancels later send"); }
        require(trace.receives == receives_before && trace.sends == sends_before && native_error_attempts == 1,
            "latched failure prevents further native attempts");
        require(trace.sockets == 1 && trace.connects == 1 && trace.forbidden == 0 && trace.resolvers == 0, "error does not create fallback");
        bind.close(); require(descriptors() == baseline, "native error descriptor leak");
    }
}
void drop_recovery(bool ipv6) {
    Peer peer(ipv6); Bind bind; expect(bind.open(peer.endpoint), Status::ok, "drop bind open");
    const auto* ops = bind.vendor_ops();
    wgc_bind_endpoint destination{}; destination.family = ipv6 ? 6 : 4; destination.port = peer.endpoint.port;
    std::memcpy(destination.address, peer.endpoint.address.octets.data(), 16);
    auto outgoing = payload;
    require(driver_send(ops, reinterpret_cast<std::uint8_t*>(outgoing.data()), outgoing.size(), &destination) == 0, "drop initial send");
    peer.accept(payload);
    for (int kind : {0, 1, 2}) {
        std::array<std::uint8_t, 16> incoming{}; incoming.fill(0xa5);
        wgc_bind_endpoint source{};
        int size = kind == 2 ? 2 : static_cast<int>(incoming.size());
        if (kind == 0) peer.reply({}); // consumed invalid frame
        else peer.reply(payload); // native MSG_TRUNC or short caller capacity
        const std::array valid{std::byte{0x42}}; peer.reply(valid);
        if (kind == 1) fault = 8;
        require(driver_receive(ops, incoming.data(), &size, &source) == 1, "consumed malformed frame then valid frame");
        require(size == 1 && incoming[0] == 0x42 && std::all_of(incoming.begin() + 1, incoming.end(), [](auto b) { return b == 0xa5; }),
            "only complete following frame published");
        expect(bind.status(), Status::ok, "consumed frame does not fail bind");
    }
}
}
extern "C" {
int __real_socket(int, int, int);
int __wrap_socket(int family, int type, int protocol) {
    if (trace_production) {
        ++trace.sockets;
        const int expected_family = trace.peer.address.family == AddressFamily::ipv4 ? AF_INET : AF_INET6;
        if (family != expected_family || (type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC)) != SOCK_DGRAM ||
            (protocol != 0 && protocol != IPPROTO_UDP)) { ++trace.forbidden; errno = EPERM; return -1; }
    }
    if (take(1)) { errno = EMFILE; return -1; }
    const int fd = __real_socket(family, type, protocol); client_fd = fd;
    if (trace_production) trace.descriptor = fd;
    return fd;
}
int __real_bind(int, const sockaddr*, socklen_t);
int __wrap_bind(int fd, const sockaddr* address, socklen_t size) {
    if (take(2)) { errno = EACCES; return -1; } return __real_bind(fd, address, size);
}
int __real_connect(int, const sockaddr*, socklen_t);
int __wrap_connect(int fd, const sockaddr* address, socklen_t size) {
    if (trace_production) {
        ++trace.connects;
        if (fd != trace.descriptor || !address || !traced_destination(address, size)) { ++trace.forbidden; errno = EPERM; return -1; }
    }
    if (take(3)) { errno = EACCES; return -1; } return __real_connect(fd, address, size);
}
int __real_setsockopt(int, int, int, const void*, socklen_t);
int __wrap_setsockopt(int fd, int level, int name, const void* value, socklen_t size) {
    if (take(4)) { errno = EACCES; return -1; } return __real_setsockopt(fd, level, name, value, size);
}
int __real_getsockname(int, sockaddr*, socklen_t*);
int __wrap_getsockname(int fd, sockaddr* address, socklen_t* size) {
    if (take(5)) { errno = EACCES; return -1; } return __real_getsockname(fd, address, size);
}
ssize_t __real_send(int, const void*, size_t, int);
ssize_t __wrap_send(int fd, const void* bytes, size_t size, int flags) {
    if (trace_production) {
        ++trace.sends;
        if (fd != trace.descriptor) { ++trace.forbidden; errno = EPERM; return -1; }
    }
    ++send_calls;
    if (send_budget >= 0 && send_budget.fetch_sub(1) == 0) { errno = send_error; return -1; }
    if (take(6)) { errno = EAGAIN; return -1; }
    if (take(7)) return static_cast<ssize_t>(size - 1);
    if (take(9)) { errno = EBADF; return -1; }
    const auto result = __real_send(fd, bytes, size, flags);
    if (result >= 0 && cancel_after_send > 0 && cancel_after_send.fetch_sub(1) == 1) batch_cancel_owner->cancel();
    return result;
}
ssize_t __real_recvmsg(int, msghdr*, int);
ssize_t __wrap_recvmsg(int fd, msghdr* message, int flags) {
    if (trace_production) {
        ++trace.receives;
        if (fd != trace.descriptor) { ++trace.forbidden; errno = EPERM; return -1; }
    }
    if (native_error(1)) return -1;
    if (take(10)) { errno = EBADF; return -1; }
    const auto result = __real_recvmsg(fd, message, flags);
    if (result >= 0 && source_mutation != 0) {
        const int field = source_mutation.exchange(0);
        ++mutated_receipts;
        auto* address = static_cast<sockaddr*>(message->msg_name);
        if (address && traced_destination(address, message->msg_namelen)) ++valid_before_mutation;
        if (trace.peer.address.family == AddressFamily::ipv4) {
            auto* source = reinterpret_cast<sockaddr_in*>(address);
            if (field == 1) reinterpret_cast<std::uint8_t*>(&source->sin_addr)[3] ^= 3;
            else if (field == 2) source->sin_port ^= htons(1);
            else if (field == 3) source->sin_family = AF_INET6;
            else if (field == 4) message->msg_namelen = sizeof(*source) - 1;
        } else {
            auto* source = reinterpret_cast<sockaddr_in6*>(address);
            if (field == 1) reinterpret_cast<std::uint8_t*>(&source->sin6_addr)[15] ^= 3;
            else if (field == 2) source->sin6_port ^= htons(1);
            else if (field == 3) source->sin6_family = AF_INET;
            else if (field == 4) message->msg_namelen = sizeof(*source) - 1;
            else if (field == 5) source->sin6_scope_id = 1;
        }
    }
    if (result >= 0 && take(8)) message->msg_flags |= MSG_TRUNC;
    return result;
}
int __real_poll(pollfd*, nfds_t, int);
int __wrap_poll(pollfd* fds, nfds_t count, int timeout) {
    if (native_error(2)) return -1;
    if (count == 2) {
        { std::lock_guard lock(observed_mutex); ++polls; observed_changed.notify_all(); }
        if (interrupts > 0) { --interrupts; errno = EINTR; return -1; }
    }
    return __real_poll(fds, count, timeout);
}
int __real_clock_gettime(clockid_t, timespec*);
int __wrap_clock_gettime(clockid_t clock, timespec* time) {
    if (clock == CLOCK_MONOTONIC && native_error(3)) return -1;
    return __real_clock_gettime(clock, time);
}
int __wrap_getaddrinfo(const char*, const char*, const addrinfo*, addrinfo**) {
    ++trace.resolvers; ++trace.forbidden; return EAI_FAIL;
}
hostent* __wrap_gethostbyname(const char*) { ++trace.resolvers; ++trace.forbidden; return nullptr; }
hostent* __wrap_gethostbyname2(const char*, int) { ++trace.resolvers; ++trace.forbidden; return nullptr; }
int __real_socketpair(int, int, int, int*);
int __wrap_socketpair(int family, int type, int protocol, int* pair) {
    if (trace_production) { ++trace.forbidden; errno = EPERM; return -1; }
    return __real_socketpair(family, type, protocol, pair);
}
ssize_t __real_sendto(int, const void*, size_t, int, const sockaddr*, socklen_t);
ssize_t __wrap_sendto(int fd, const void* bytes, size_t size, int flags, const sockaddr* peer, socklen_t length) {
    if (trace_production) { ++trace.forbidden; errno = EPERM; return -1; }
    return __real_sendto(fd, bytes, size, flags, peer, length);
}
ssize_t __real_sendmsg(int, const msghdr*, int);
ssize_t __wrap_sendmsg(int fd, const msghdr* message, int flags) {
    if (trace_production) { ++trace.forbidden; errno = EPERM; return -1; }
    return __real_sendmsg(fd, message, flags);
}
int __real_listen(int, int);
int __wrap_listen(int fd, int backlog) {
    if (trace_production) { ++trace.forbidden; errno = EPERM; return -1; }
    return __real_listen(fd, backlog);
}
int __real_accept(int, sockaddr*, socklen_t*);
int __wrap_accept(int fd, sockaddr* address, socklen_t* length) {
    if (trace_production) { ++trace.forbidden; errno = EPERM; return -1; }
    return __real_accept(fd, address, length);
}
}
int main(int argc, char** argv) {
    try {
        require(argc == 2, "case argument"); const std::string_view name = argv[1];
        if (name == "ipv4" || name == "ipv6") exchange(name == "ipv6");
        else if (name == "faults") faults();
        else if (name == "interrupted") interrupted();
        else if (name == "cancel" || name == "cycles") cancellation(name == "cycles" ? 100 : 1);
        else if (name == "vendor-ipv4" || name == "vendor-ipv6") vendor(name == "vendor-ipv6");
        else if (name == "vendor-batches-ipv4" || name == "vendor-batches-ipv6") batches(name == "vendor-batches-ipv6");
        else if (name == "endpoints-ipv4" || name == "endpoints-ipv6") endpoints(name == "endpoints-ipv6");
        else if (name == "socket-loss-ipv4" || name == "socket-loss-ipv6") socket_loss(name == "socket-loss-ipv6");
        else if (name == "source-fields-ipv4" || name == "source-fields-ipv6") source_fields(name == "source-fields-ipv6");
        else if (name == "receive-errors-ipv4" || name == "receive-errors-ipv6") receive_errors(name == "receive-errors-ipv6");
        else if (name == "drop-recovery-ipv4" || name == "drop-recovery-ipv6") drop_recovery(name == "drop-recovery-ipv6");
        else require(wgc::test::run_shared_case(name), "unknown case");
        std::cout << name << ": passed\n"; return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
