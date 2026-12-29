// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "packets.hpp"
#include "internal/packet.hpp"
#include "internal/runtime.hpp"
#include "vendor_driver.h"
#include "../platform/network_guard.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/mem.h"
#include "lwip/pbuf.h"
}
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <new>
#include <thread>
#include <vector>

using namespace wgc;
namespace {
std::atomic<int> fail_new{-1};
std::atomic<bool> fail_calloc{};
std::atomic<std::size_t> live_allocations{};
std::array<std::atomic<void*>, 16> c_allocations{};
std::atomic<unsigned> live_c_allocations{};
thread_local bool hold_lock{};
thread_local bool hold_after_lock{};
#if !defined(WGC_WINDOWS_CONTRACT_TEST)
thread_local bool fail_try{};
#endif
struct Gate {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered{}, released{}, expired{};
    bool wait() {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, std::chrono::seconds(2), [this] { return entered; });
    }
    void release() { std::lock_guard lock(mutex); released = true; changed.notify_all(); }
    void block() {
        std::unique_lock lock(mutex); entered = true; changed.notify_all();
        // Test timeout also releases the injected hold, never strands a join.
        expired = !changed.wait_for(lock, std::chrono::seconds(2), [this] { return released; });
    }
    bool held() { std::lock_guard lock(mutex); return entered && !released && !expired; }
    void reset() { std::lock_guard lock(mutex); entered = released = expired = false; }
} lock_gate, poll_gate;
std::atomic<bool> observe_poll{};
std::atomic<bool> fail_poll{};
std::atomic<unsigned> poll_attempts{};
unsigned checks{};
#define CHECK(condition) do { ++checks; if (!(condition)) { \
    std::fprintf(stderr, "owner packet check failed line %d\n", __LINE__); return false; \
} } while (0)
void* allocate(std::size_t size) {
    int step = fail_new.load();
    if (step >= 0 && fail_new.fetch_sub(1) == 0) throw std::bad_alloc{};
    auto* out = std::malloc(size == 0 ? 1 : size);
    if (!out) throw std::bad_alloc{};
    ++live_allocations; return out;
}
void release(void* ptr) { if (ptr) { --live_allocations; std::free(ptr); } }
struct Fixture {
    Address local{}, remote{};
    Prefix route{};
    ConfigView config{};
    Fixture(std::size_t packets = 2, std::size_t bytes = 1200) {
        local.octets[0] = remote.octets[0] = std::byte{10};
        local.octets[3] = std::byte{2}; remote.octets[3] = std::byte{1};
        route.network.octets[0] = std::byte{10}; route.length = 8;
        config.local_addresses = {&local, 1}; config.allowed = {&route, 1};
        config.mtu = 576; config.queue_packet_limit = packets; config.queue_byte_limit = bytes;
    }
};
using Bytes = std::vector<std::byte>;
void word(Bytes& bytes, std::size_t offset, std::size_t value) {
    bytes[offset] = static_cast<std::byte>((value >> 8) & 255);
    bytes[offset + 1] = static_cast<std::byte>(value & 255);
}
Bytes packet(bool incoming, std::size_t size = 576) {
    Bytes bytes(size, std::byte{0x71});
    std::fill_n(bytes.begin(), 28, std::byte{});
    bytes[0] = std::byte{0x45}; word(bytes, 2, size); bytes[8] = std::byte{64}; bytes[9] = std::byte{17};
    bytes[12] = bytes[16] = std::byte{10};
    bytes[15] = incoming ? std::byte{1} : std::byte{2};
    bytes[19] = incoming ? std::byte{2} : std::byte{1};
    word(bytes, 20, incoming ? 53 : 40000); word(bytes, 22, incoming ? 40000 : 53);
    word(bytes, 24, size - 20); return bytes;
}
struct Chain {
    pbuf* value{};
    unsigned pieces{};
    explicit Chain(const Bytes& bytes, std::size_t split = 0) {
        value = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(split == 0 ? bytes.size() : split), PBUF_RAM);
        if (!value) return;
        ++pieces;
        if (split != 0) {
            auto* tail = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(bytes.size() - split), PBUF_RAM);
            if (!tail) return;
            ++pieces; pbuf_cat(value, tail);
        }
        if (pbuf_take(value, bytes.data(), static_cast<u16_t>(bytes.size())) != ERR_OK) std::abort();
    }
    bool free_once() {
        auto* current = value; value = nullptr;
        return current && pbuf_free(current) == pieces;
    }
    ~Chain() { if (value) (void)pbuf_free(value); }
};
bool permit(PacketPolicy& policy, const Fixture& f) {
    FlowId id;
    return policy.permit_flow(InnerProtocol::udp, {f.local, 40000}, {f.remote, 53}, id) == Status::ok;
}
void wake(void* ctx) noexcept { ++*static_cast<std::atomic<unsigned>*>(ctx); }
bool chains() {
    Fixture f; PacketPolicy policy(f.config); Packets queues;
    CHECK(permit(policy, f)); CHECK(queues.initialize(f.config, policy, {}) == Status::ok);
    CHECK(owner_tun_metadata(queues.vendor_ops(), 576));
    const auto bytes = packet(false); Chain chain(bytes, 13);
    CHECK(chain.value && chain.pieces == 2 && chain.value->len == 13 && chain.value->tot_len == 576);
    CHECK(queues.output(chain.value) == Status::ok);
    CHECK(chain.free_once()); // adapter holds neither a pbuf ref nor a release obligation
    std::array<std::uint8_t, 608> read{}; read.fill(0xa5);
    CHECK(owner_tun_read(queues.vendor_ops(), read.data(), static_cast<int>(read.size()), 16) == 576);
    CHECK(std::memcmp(read.data() + 16, bytes.data(), bytes.size()) == 0);
    CHECK(read[15] == 0xa5 && read[592] == 0xa5);
    Chain too_large(packet(false, 577));
    CHECK(queues.output(too_large.value) == Status::invalid_argument); CHECK(too_large.free_once());
    Chain malformed(packet(false, 100)); malformed.value->tot_len = 200;
    CHECK(queues.output(malformed.value) == Status::invalid_argument); CHECK(malformed.free_once());
    Chain denied(packet(true));
    CHECK(queues.output(denied.value) == Status::denied); CHECK(denied.free_once());
    Packet owned; CHECK(Packet::copy(bytes, 576, owned) == Status::ok);
    Packet moved(std::move(owned)); CHECK(owned.bytes().empty() && moved.bytes().size() == 576);
    Packet other; other = std::move(moved); CHECK(moved.bytes().empty());
    CHECK(std::memcmp(other.bytes().data(), bytes.data(), 576) == 0);
    CHECK(Packet::copy(other.bytes(), 576, other) == Status::ok);
    CHECK(std::memcmp(other.bytes().data(), bytes.data(), 576) == 0);
    CHECK(Packet::copy(bytes, 575, other) == Status::invalid_argument && other.bytes().empty());
    return true;
}
bool queues() {
    Fixture f; PacketPolicy policy(f.config); std::atomic<unsigned> wakes{}; Packets queues;
    CHECK(permit(policy, f)); CHECK(queues.initialize(f.config, policy, {wake, &wakes}) == Status::ok);
    auto outgoing = packet(false); Chain chain(outgoing);
    for (int i = 0; i < 2; ++i) CHECK(queues.output(chain.value) == Status::ok);
    CHECK(queues.output(chain.value) == Status::exhausted);
    CHECK(queues.stats(true).packets == 2 && queues.stats(true).bytes == 1152 && queues.stats(true).pressure == 1);
    auto incoming = packet(true); std::vector<std::uint8_t> rx(16 + incoming.size(), 0xa5);
    std::memcpy(rx.data() + 16, incoming.data(), incoming.size());
    for (int i = 0; i < 2; ++i) CHECK(owner_tun_write(queues.vendor_ops(), rx.data(), 592, 16) == 1);
    CHECK(owner_tun_write(queues.vendor_ops(), rx.data(), 592, 16) == -1);
    CHECK(queues.stats(false).packets == 2 && queues.stats(false).bytes == 1152 && queues.stats(false).pressure == 1);
    CHECK(wakes == 2);
    std::fill(rx.begin(), rx.end(), 0); // ingress owns a copy
    std::array<std::byte, 576> out{}; std::size_t count = 999;
    CHECK(queues.receive(out, count) == Status::ok && count == 576 && std::equal(out.begin(), out.end(), incoming.begin()));
    CHECK(queues.receive(out, count) == Status::ok && count == 576);
    CHECK(queues.receive(out, count) == Status::exhausted && count == 0);
    CHECK(queues.stats(false).peak_packets == 2 && queues.stats(false).peak_bytes == 1152);
    // Both ring cursors wrap across the fixed byte storage; no hot-path allocations.
    std::array<std::uint8_t, 608> tx{};
    const auto live = live_allocations.load();
    for (int i = 0; i < 100; ++i) {
        if (i < 2) CHECK(owner_tun_read(queues.vendor_ops(), tx.data(), 608, 16) == 576);
        CHECK(queues.output(chain.value) == Status::ok);
        CHECK(owner_tun_read(queues.vendor_ops(), tx.data(), 608, 16) == 576);
        CHECK(std::memcmp(tx.data() + 16, outgoing.data(), 576) == 0);
    }
    CHECK(live_allocations == live);
    CHECK(queues.stats(true).allocated_bytes == 1200 && queues.stats(false).allocated_bytes == 1200);
    // Separate byte pressure with spare packet slots.
    Fixture small(3, 600); PacketPolicy small_policy(small.config); Packets byte_queue;
    CHECK(permit(small_policy, small)); CHECK(byte_queue.initialize(small.config, small_policy, {}) == Status::ok);
    CHECK(byte_queue.output(chain.value) == Status::ok && byte_queue.output(chain.value) == Status::exhausted);
    std::memcpy(rx.data() + 16, incoming.data(), incoming.size());
    CHECK(owner_tun_write(byte_queue.vendor_ops(), rx.data(), 592, 16) == 1);
    CHECK(owner_tun_write(byte_queue.vendor_ops(), rx.data(), 592, 16) == -1);
    CHECK(byte_queue.stats(true).pressure == 1 && byte_queue.stats(false).pressure == 1);
    // Invalid later batch element has no prefix admission. Write lengths include offset.
    std::uint8_t* buffers[]{rx.data(), rx.data()}; int sizes[]{592, 593};
    CHECK(owner_tun_batch(queues.vendor_ops(), buffers, sizes, 2, 16) == -1);
    CHECK(queues.stats(false).packets == 0);
    CHECK(owner_tun_write(queues.vendor_ops(), rx.data(), 592, -1) == -1);
    CHECK(owner_tun_write(queues.vendor_ops(), nullptr, 592, 16) == -1);
    CHECK(owner_tun_write(queues.vendor_ops(), rx.data(), 16, 16) == -1);
    CHECK(queues.stats(false).rejected == 4);
    CHECK(owner_tun_write(queues.vendor_ops(), rx.data(), 592, 16) == 1);
    out.fill(std::byte{0x77}); const auto short_unchanged = out;
    CHECK(queues.receive(std::span<std::byte>{out}.first(575), count) == Status::buffer_too_small && count == 576);
    CHECK(out == short_unchanged && queues.stats(false).packets == 0);
    incoming[19] = std::byte{99}; std::memcpy(rx.data() + 16, incoming.data(), incoming.size());
    CHECK(owner_tun_write(queues.vendor_ops(), rx.data(), 592, 16) == 1);
    out.fill(std::byte{0x77}); const auto unchanged = out;
    CHECK(queues.receive(out, count) == Status::denied && count == 0 && out == unchanged);
    CHECK(queues.stats(false).rejected == 6);
    queues.cancel();
    CHECK(queues.stats(true).packets == 0 && queues.stats(true).bytes == 0);
    CHECK(queues.stats(false).packets == 0 && queues.stats(false).bytes == 0);
    CHECK(chain.free_once()); return true;
}
bool allocation() {
    Fixture f; PacketPolicy policy(f.config);
    const auto baseline = live_allocations.load();
    // Every C++ allocation during initialization: adapter, two rings and three runtime states.
    for (int step = 0; step < 6; ++step) {
        { Packets queues; fail_new = step;
          const auto result = queues.initialize(f.config, policy, {}); fail_new = -1;
          CHECK(result == Status::exhausted && !queues.vendor_ops()); }
        CHECK(live_allocations == baseline);
    }
    { Packets queues; fail_calloc = true;
      CHECK(queues.initialize(f.config, policy, {}) == Status::exhausted && !queues.vendor_ops()); }
    CHECK(live_allocations == baseline);
    { Packet packet; const auto bytes = ::packet(false);
      for (int step = 0; step < 2; ++step) {
          fail_new = step; const auto result = Packet::copy(bytes, 576, packet); fail_new = -1;
          CHECK(result == Status::exhausted && packet.bytes().empty());
      }
    }
    CHECK(live_allocations == baseline);
    { Packets queues; CHECK(queues.initialize(f.config, policy, {}) == Status::ok);
      CHECK(queues.initialize(f.config, policy, {}) == Status::invalid_argument); }
    CHECK(live_allocations == baseline); return true;
}
bool contention() {
    Fixture f; PacketPolicy policy(f.config); Packets queues;
    CHECK(permit(policy, f)); CHECK(queues.initialize(f.config, policy, {}) == Status::ok);
    auto incoming = packet(true); std::array<std::uint8_t, 608> rx{};
    std::memcpy(rx.data() + 16, incoming.data(), incoming.size());
    Chain outgoing(packet(false)); CHECK(outgoing.value);
    lock_gate.reset(); std::atomic<int> result{-99};
    std::thread worker([&] {
        hold_after_lock = true;
        result = owner_tun_write(queues.vendor_ops(), rx.data(), 592, 16);
    });
    const bool acquired = lock_gate.wait();
    // The engine worker owns the actual queue mutex and cannot progress until
    // release. Owner work must finish while that injected hold remains active.
    const auto output = queues.output(outgoing.value);
    const auto invalid = queues.output(nullptr);
    std::array<std::byte, 576> out{}; out.fill(std::byte{0x55}); const auto unchanged = out;
    std::size_t count = 999;
    const auto input = queues.receive(out, count);
    const bool completed_before_release = lock_gate.held();
    const auto transmitted = policy.counters().transmitted;
    const auto received = policy.counters().received;
    lock_gate.release(); worker.join();
    CHECK(acquired && completed_before_release && result == 1);
    CHECK(output == Status::exhausted && invalid == Status::invalid_argument);
    CHECK(input == Status::exhausted && count == 0 && out == unchanged);
    CHECK(transmitted == 0 && received == 0);
    CHECK(queues.stats(true).packets == 0 && queues.stats(true).bytes == 0);
    CHECK(queues.stats(true).pressure == 1 && queues.stats(true).rejected == 1);
    CHECK(queues.stats(false).packets == 1);
    // Refused output must not activate this flow's inbound permission metadata.
    CHECK(queues.receive(out, count) == Status::denied && count == 0);
    CHECK(outgoing.free_once());
#if !defined(WGC_WINDOWS_CONTRACT_TEST)
    // Even an unexpected try-lock failure cannot reenter the held queue mutex.
    Packets failed; CHECK(failed.initialize(f.config, policy, {}) == Status::ok);
    Chain another(packet(false)); CHECK(another.value);
    lock_gate.reset(); result = -99;
    std::thread second([&] {
        hold_after_lock = true;
        result = owner_tun_write(failed.vendor_ops(), rx.data(), 592, 16);
    });
    const bool second_acquired = lock_gate.wait(); fail_try = true;
    const auto failure = failed.output(another.value);
    const bool failed_before_release = lock_gate.held();
    lock_gate.release(); second.join();
    CHECK(second_acquired && failed_before_release);
    CHECK(failure == Status::system_error && failed.status() == Status::system_error && result == -1);
    CHECK(failed.stats(false).packets == 0 && failed.stats(true).packets == 0);
    CHECK(another.free_once());
#endif
    return true;
}
bool batches() {
    Fixture f(3, 1800); PacketPolicy policy(f.config); Packets queues;
    CHECK(permit(policy, f)); CHECK(queues.initialize(f.config, policy, {}) == Status::ok);
    Chain outgoing(packet(false)); CHECK(outgoing.value && queues.output(outgoing.value) == Status::ok);
    std::array<std::uint8_t, 608> read{};
    CHECK(owner_tun_read(queues.vendor_ops(), read.data(), 608, 16) == 576);
    std::array<Bytes, 4> expected{packet(true),packet(true),packet(true),packet(true)};
    for (std::size_t i = 0; i < expected.size(); ++i) expected[i].back() = static_cast<std::byte>(0x11 * (i + 1));
    std::array<std::array<std::uint8_t, 608>, 3> borrowed{};
    std::uint8_t* buffers[]{borrowed[0].data(), borrowed[1].data(), borrowed[2].data()};
    const int sizes[]{592, 592, 592};
    auto fill = [&] {
        for (std::size_t i = 0; i < borrowed.size(); ++i)
            std::memcpy(borrowed[i].data() + 16, expected[i].data(), expected[i].size());
    };
    fill();
    CHECK(owner_tun_batch(queues.vendor_ops(), buffers, sizes, 3, 16) == 3);
    for (auto& bytes : borrowed) bytes.fill(0); // worker released/reused every input
    std::array<std::byte, 576> out{}; std::size_t count = 999;
    for (std::size_t i = 0; i < 3; ++i) {
        CHECK(queues.receive(out, count) == Status::ok && count == 576);
        CHECK(std::equal(out.begin(), out.end(), expected[i].begin()));
    }
    CHECK(queues.stats(false).dropped == 0);
    // Preexisting D then valid batch A/B/C: only A/B fit, C is dropped once.
    std::memcpy(read.data() + 16, expected[3].data(), 576);
    CHECK(owner_tun_write(queues.vendor_ops(), read.data(), 592, 16) == 1);
    fill(); CHECK(owner_tun_batch(queues.vendor_ops(), buffers, sizes, 3, 16) == 2);
    for (auto& bytes : borrowed) bytes.fill(0);
    read.fill(0);
    CHECK(queues.stats(false).packets == 3 && queues.stats(false).bytes == 1728);
    CHECK(queues.stats(false).dropped == 1 && queues.stats(false).pressure == 1);
    for (auto i : {3, 0, 1}) {
        CHECK(queues.receive(out, count) == Status::ok && count == 576);
        CHECK(std::equal(out.begin(), out.end(), expected[static_cast<std::size_t>(i)].begin()));
    }
    CHECK(queues.receive(out, count) == Status::exhausted && count == 0);
    CHECK(queues.stats(false).packets == 0 && queues.stats(false).bytes == 0);
    CHECK(outgoing.free_once()); return true;
}
bool close_races() {
    Fixture f; PacketPolicy policy(f.config); Packets queues;
    CHECK(permit(policy, f)); CHECK(queues.initialize(f.config, policy, {}) == Status::ok);
    std::array<std::uint8_t, 608> read{}; std::atomic<int> result{-99};
    observe_poll = true; poll_gate.reset();
    std::thread consumer([&] { result = owner_tun_read(queues.vendor_ops(), read.data(), 608, 16); });
    const bool waiting = poll_gate.wait();
    owner_tun_close(queues.vendor_ops()); poll_gate.release(); consumer.join(); observe_poll = false;
    CHECK(waiting && result == 0); // empty read really reached backend wait, close wakes it
    CHECK(owner_tun_read(queues.vendor_ops(), read.data(), 608, 16) == 0);
    auto incoming = packet(true); std::memcpy(read.data() + 16, incoming.data(), incoming.size());
    CHECK(owner_tun_write(queues.vendor_ops(), read.data(), 592, 16) == -1);
    // Pause enqueue before queue lock, close, then release: no late publication.
    for (bool dequeue : {false, true}) {
        Packets active; CHECK(active.initialize(f.config, policy, {}) == Status::ok);
        if (dequeue) CHECK(owner_tun_write(active.vendor_ops(), read.data(), 592, 16) == 1);
        lock_gate.reset(); std::array<std::byte, 576> out{}; std::size_t count = 999;
        std::atomic<Status> status{Status::ok};
        std::thread actor([&] {
            hold_lock = true;
            if (dequeue) status = active.receive(out, count);
            else result = owner_tun_write(active.vendor_ops(), read.data(), 592, 16);
            hold_lock = false;
        });
        const bool held = lock_gate.wait(); active.cancel(); lock_gate.release(); actor.join();
        CHECK(held); CHECK(dequeue ? (status == Status::closed && count == 0) : result == -1);
        CHECK(active.stats(false).packets == 0 && active.stats(false).bytes == 0);
        owner_tun_cancel(active.vendor_ops()); owner_tun_close(active.vendor_ops());
    }
    // Full TX/RX rings never make close wait for consumers.
    Packets full; CHECK(full.initialize(f.config, policy, {}) == Status::ok);
    Chain chain(packet(false));
    for (int i = 0; i < 2; ++i) {
        CHECK(full.output(chain.value) == Status::ok);
        CHECK(owner_tun_write(full.vendor_ops(), read.data(), 592, 16) == 1);
    }
    full.cancel(); CHECK(full.output(chain.value) == Status::closed);
    CHECK(full.stats(true).packets == 0 && full.stats(false).packets == 0);
    CHECK(full.status() == Status::ok);
    CHECK(chain.free_once());
    // A native wait error is terminal and observable, never an empty-read retry.
    Packets failed; CHECK(failed.initialize(f.config, policy, {}) == Status::ok);
    const auto before_poll = poll_attempts.load(); fail_poll = true;
    CHECK(owner_tun_read(failed.vendor_ops(), read.data(), 608, 16) == 0);
    CHECK(poll_attempts == before_poll + 1 && failed.status() == Status::invalid_argument);
    CHECK(owner_tun_read(failed.vendor_ops(), read.data(), 608, 16) == 0);
    CHECK(owner_tun_write(failed.vendor_ops(), read.data(), 592, 16) == -1);
    CHECK(poll_attempts == before_poll + 1); return true;
}
}
void* operator new(std::size_t size) { return allocate(size); }
void* operator new[](std::size_t size) { return allocate(size); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
    try { return allocate(size); } catch (...) { return nullptr; }
}
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
    try { return allocate(size); } catch (...) { return nullptr; }
}
void operator delete(void* ptr, const std::nothrow_t&) noexcept { release(ptr); }
void operator delete[](void* ptr, const std::nothrow_t&) noexcept { release(ptr); }
void operator delete(void* ptr) noexcept { release(ptr); }
void operator delete[](void* ptr) noexcept { release(ptr); }
void operator delete(void* ptr, std::size_t) noexcept { release(ptr); }
void operator delete[](void* ptr, std::size_t) noexcept { release(ptr); }
#if !defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" void* __real_calloc(std::size_t, std::size_t);
#endif
extern "C" void* __wrap_calloc(std::size_t n, std::size_t size) {
    if (fail_calloc.exchange(false)) return nullptr;
#if defined(WGC_WINDOWS_CONTRACT_TEST)
    auto* out = std::calloc(n, size);
#else
    auto* out = __real_calloc(n, size);
#endif
    if (out) {
        bool recorded = false;
        for (auto& slot : c_allocations) {
            void* empty = nullptr;
            if (slot.compare_exchange_strong(empty, out)) { ++live_c_allocations; recorded = true; break; }
        }
        if (!recorded) std::abort();
    }
    return out;
}
#if !defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" void __real_free(void*);
#endif
extern "C" void __wrap_free(void* pointer) {
    if (pointer) for (auto& slot : c_allocations) {
        void* expected = pointer;
        if (slot.compare_exchange_strong(expected, nullptr)) { --live_c_allocations; break; }
    }
#if defined(WGC_WINDOWS_CONTRACT_TEST)
    std::free(pointer);
#else
    __real_free(pointer);
#endif
}
#if defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" int contract_native_clock(std::uint64_t*) noexcept { return 0; }
extern "C" int contract_native_wait() noexcept {
    ++poll_attempts;
    if (fail_poll.exchange(false)) return 1;
    if (observe_poll) poll_gate.block();
    return 0;
}
extern "C" void contract_native_lock_before() noexcept {
    if (hold_lock) { hold_lock = false; lock_gate.block(); }
}
extern "C" void contract_native_lock_after() noexcept {
    if (hold_after_lock) { hold_after_lock = false; lock_gate.block(); }
}
#else
extern "C" int __real_poll(void*, unsigned long, int);
extern "C" int __wrap_poll(void* fds, unsigned long count, int timeout) {
    ++poll_attempts;
    if (fail_poll.exchange(false)) { errno = EINVAL; return -1; }
    if (observe_poll) poll_gate.block();
    return __real_poll(fds, count, timeout);
}
extern "C" Status __real__ZN3wgc8platform5Mutex4lockEv(platform::Mutex*);
extern "C" Status __wrap__ZN3wgc8platform5Mutex4lockEv(platform::Mutex* mutex) {
    if (hold_lock) { hold_lock = false; lock_gate.block(); }
    const auto result = __real__ZN3wgc8platform5Mutex4lockEv(mutex);
    if (hold_after_lock && result == Status::ok) { hold_after_lock = false; lock_gate.block(); }
    return result;
}
extern "C" Status __real__ZN3wgc8platform5Mutex8try_lockEv(platform::Mutex*);
extern "C" Status __wrap__ZN3wgc8platform5Mutex8try_lockEv(platform::Mutex* mutex) {
    if (hold_lock) { hold_lock = false; lock_gate.block(); }
    if (fail_try) { fail_try = false; return Status::system_error; }
    return __real__ZN3wgc8platform5Mutex8try_lockEv(mutex);
}
#endif
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    mem_init();
    bool ok = false;
    if (std::strcmp(argv[1], "chains") == 0) ok = chains();
    else if (std::strcmp(argv[1], "queues") == 0) ok = queues();
    else if (std::strcmp(argv[1], "allocation") == 0) ok = allocation();
    else if (std::strcmp(argv[1], "close") == 0) ok = close_races();
    else if (std::strcmp(argv[1], "contention") == 0) ok = contention();
    else if (std::strcmp(argv[1], "batches") == 0) ok = batches();
    else return 2;
    std::printf("%s: %u assertions, network attempts %zu, outstanding C++/C owners %zu/%u\n",
        argv[1], checks, network_attempts(), live_allocations.load(), live_c_allocations.load());
    const bool passed = ok && network_attempts() == 0 && live_allocations == 0 && live_c_allocations == 0;
    std::printf("RESULT portable-packets case=%s passed=%u failed=%u skipped=0 assertions=%u\n",
        argv[1], passed ? 1U : 0U, passed ? 0U : 1U, checks);
    return ok && network_attempts() == 0 && live_allocations == 0 && live_c_allocations == 0 ? 0 : 1;
}
