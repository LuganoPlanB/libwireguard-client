// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "../stress/quiescence.hpp"
#include "engine_bridge.h"
#include "lifetime_driver.h"
#include "thread_observer.hpp"
#include "../api/config_fixture.h"
#include "internal/owner.hpp"
#include "internal/engine.hpp"
#include "internal/runtime.hpp"
#include <array>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>

using namespace wgc;
namespace {
void check(bool value, const char* cause) { if (!value) throw std::runtime_error(cause); }
struct Hold {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered{}, released{};
    void pause() noexcept {
        std::unique_lock lock(mutex); entered = true; changed.notify_all();
        (void)changed.wait_for(lock, std::chrono::seconds(3), [&] { return released; });
    }
    bool await() { std::unique_lock lock(mutex); return changed.wait_for(lock, std::chrono::seconds(2), [&] { return entered; }); }
    void release() noexcept { std::lock_guard lock(mutex); released = true; changed.notify_all(); }
};
struct Allocation { std::atomic<void*> pointer{}; std::atomic<std::size_t> size{}; std::atomic<unsigned> secret{}; };
std::array<Allocation, 4096> allocations;
std::atomic<unsigned> live_allocations{}, peer_frees{}, device_frees{}, bad_wipes{}, wipe96{}, tracking_overflow{};
std::atomic<bool> fail_peer_queue{}, fail_timer{}, fail_ready{}, lost{}, proxy_read{}, hold_submit{}, monitor{}, fault_wait{}, fault_signal{};
std::atomic<bool> cleanup_pressure{};
std::atomic<bool> late_loss{};
std::atomic<unsigned> receives_entered{};
std::atomic<unsigned> tun_entered{};
std::atomic<bool> fault_clock{};
std::atomic<unsigned> cleanup_failures{};
std::atomic<unsigned> creates{}, submits{}, callbacks{}, gate_waits{}, blocked_gate_locks{}, thread_calls{};
std::atomic<std::int64_t> clock_gap{};
std::atomic<unsigned> owner_gap_reads{};
std::atomic<bool> resumed{};
std::atomic<platform::Event*> gate_event{};
std::atomic<platform::Clock*> gate_clock{};
std::atomic<Owner*> stack_owner{};
std::atomic<wgc_tunnel*> current_handle{};
std::atomic<bool> self_denied{};
OwnerCallbacks hooks;
Hold submit_hold, tun_hold;
thread_local bool in_submit{};
void record(void* pointer, std::size_t size, unsigned secret) noexcept {
    if (!pointer) return;
    for (auto& item : allocations) {
        void* empty{};
        if (item.pointer.compare_exchange_strong(empty, reinterpret_cast<void*>(1))) {
            item.size = size; item.secret = secret; item.pointer.store(pointer); ++live_allocations; return;
        }
    }
    ++tracking_overflow;
}
void releasing(void* pointer) noexcept {
    if (!pointer) return;
    for (auto& item : allocations) {
        auto expected = pointer;
        if (!item.pointer.compare_exchange_strong(expected, reinterpret_cast<void*>(1))) continue;
        if (item.secret) {
            const auto* bytes = static_cast<const unsigned char*>(pointer);
            bool zero = true; for (std::size_t i = 0; i < item.size.load(); ++i) zero = zero && bytes[i] == 0;
            if (!zero) ++bad_wipes;
            if (item.secret == 1) ++peer_frees; else ++device_frees;
        }
        item.pointer.store(nullptr); --live_allocations; return;
    }
}
struct Handle {
    wgc_tunnel* value{};
    ~Handle() { wgc_release(value); }
};
struct Fixture {
    config_fixture config{};
    int socket{-1};
    Fixture() {
        config_fixture_init(&config); config.config.resolver = nullptr;
        config.config.preshared_key = config.psk; config.config.preshared_key_size = 32;
        socket = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        sockaddr_in address{}; address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        check(socket >= 0 && ::bind(socket, reinterpret_cast<sockaddr*>(&address), sizeof(address)) == 0, "silent peer bind");
        socklen_t size = sizeof(address);
        check(getsockname(socket, reinterpret_cast<sockaddr*>(&address), &size) == 0, "silent peer port");
        config.config.peer.port = ntohs(address.sin_port);
    }
    ~Fixture() { if (socket >= 0) ::close(socket); std::memset(&config, 0, sizeof(config)); }
};
wgc_tunnel_status snapshot(wgc_tunnel* value) {
    wgc_tunnel_status out{}; out.size = sizeof(out); out.version = WGC_ABI_VERSION;
    check(wgc_status(value, &out) == WGC_OK, "status snapshot"); return out;
}
std::size_t resources(const char* path) {
    std::size_t size{}; for (const auto& entry : std::filesystem::directory_iterator(path)) { (void)entry; ++size; } return size;
}
void clean() { check(!bad_wipes && !tracking_overflow, "secret wipe or allocation registry failure"); }
void command(void*, std::uint64_t token, Status result, std::span<const std::byte>) {
    if (result != Status::ok) return;
    if (token == 5) { resumed = true; return; }
    if (token == 4) {
        self_denied = wgc_close(current_handle.load()) == WGC_INVALID && wgc_cancel(current_handle.load()) == WGC_INVALID;
        ++callbacks; return;
    }
    if (token == 2) { check(lifetime_seed_pcbs() == 0, "seed PCBs"); ++callbacks; return; }
    if (token == 3) { check(stack_owner.load()->schedule(60000, 99) == Status::ok, "old owner timer"); ++callbacks; return; }
    if (token == 99) { ++callbacks; return; }
    const std::array<std::byte, 20> data{};
    Packet packet; check(Packet::copy(data, 1420, packet) == Status::ok, "probe packet");
    (void)hooks.transmit(hooks.context, std::move(packet)); ++callbacks;
}
template<class Predicate> bool until(Predicate predicate) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (!predicate() && std::chrono::steady_clock::now() < deadline) std::this_thread::yield();
    return predicate();
}
void post(std::uint64_t token) { OwnerCommand value; value.token = token; check(stack_owner.load()->post(std::move(value)) == Status::ok, "post actor command"); }
void cycles_case() {
    Fixture fixture;
    const auto fds = resources("/proc/self/fd"), threads = resources("/proc/self/task");
    const auto live = live_allocations.load();
    const auto peers = peer_frees.load(), devices = device_frees.load();
    for (unsigned i = 0; i < 1000; ++i) {
        Handle handle;
        check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "cycle open");
        const auto wipes = wipe96.load();
        check(wgc_close(handle.value) == WGC_OK && wgc_close(handle.value) == WGC_OK, "cycle/double close");
        check(wipe96 == wipes + 1, "one snapshot wipe at close");
        check(snapshot(handle.value).state == WGC_STATE_CLOSED, "old handle closed");
        check(resources("/proc/self/fd") == fds && live_allocations == live,"immediate cycle fd/queue/pool baseline");
        clean();
        check(thread_observer::proc_baseline(threads,"cycle-close"),"cycle joins or proc baseline");
    }
    check(peer_frees == peers + 1000 && device_frees == devices + 1000, "vendor lifetime counts");
    std::puts("cycles=1000 double_closes=1000 wiped_peers=1000 wiped_devices=1000 baseline_restored=1000");
}
void concurrent_case() {
    Fixture fixture;
    for (unsigned round = 0; round < 100; ++round) {
        Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "concurrent open");
        const auto wipes = wipe96.load();
        std::array<wgc_error, 2> results{};
        std::barrier gate(3);
        std::thread a([&] { gate.arrive_and_wait(); results[0] = wgc_close(handle.value); });
        std::thread b([&] { gate.arrive_and_wait(); results[1] = wgc_close(handle.value); });
        gate.arrive_and_wait(); a.join(); b.join();
        check(results[0] == WGC_OK && results[1] == WGC_OK && wipe96 == wipes + 1, "serialized close wipe");
        Handle next; check(wgc_open(&fixture.config.config, &next.value) == WGC_OK, "new generation");
        check(snapshot(handle.value).state == WGC_STATE_CLOSED && wgc_cancel(handle.value) == WGC_CLOSED, "old handle reached new generation");
        check(wgc_close(next.value) == WGC_OK, "new close"); clean();
    }
    std::puts("concurrent_close_rounds=100 single_snapshot_wipes=100 old_handle_isolation=100");
}
void failed_case(bool queue) {
    Fixture fixture;
    const auto live = live_allocations.load(), peers = peer_frees.load(), devices = device_frees.load();
    const auto fds = resources("/proc/self/fd"), threads = resources("/proc/self/task");
    fail_peer_queue = queue; fail_timer = !queue; thread_calls = 0;
    Handle handle;
    check(wgc_open(&fixture.config.config, &handle.value) == WGC_RESOURCE && !handle.value, "partial peer failure");
    fail_peer_queue = false; fail_timer = false;
    if (peer_frees != peers + 1 || device_frees != devices + 1 || live_allocations != live)
        std::fprintf(stderr, "peer_frees=%u device_frees=%u allocations=%u/%u bad_wipes=%u\n",
            peer_frees.load()-peers, device_frees.load()-devices, live_allocations.load(), live, bad_wipes.load());
    check(peer_frees == peers + 1 && device_frees == devices + 1 && live_allocations == live, "failed peer allocations");
    check(resources("/proc/self/fd") == fds,"failed peer immediate descriptors"); clean();
    check(thread_observer::proc_baseline(threads,"partial-peer"),"failed peer joins or proc baseline");
    check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK && wgc_close(handle.value) == WGC_OK, "partial peer recovery");
    std::puts(queue ? "failed_peer_staged_queue=1 wiped_before_free=1 recovered=1" : "failed_peer_timer=1 wiped_before_free=1 recovered=1");
}
void readiness_case() {
    Fixture fixture; fail_ready = true;
    Handle handle;
    check(wgc_open(&fixture.config.config, &handle.value) == WGC_CLOSED && !handle.value, "owner failure published handle");
    check(thread_observer::all_joined(),"failed owner startup missing join");
    fail_ready = false;
    check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK && wgc_close(handle.value) == WGC_OK, "owner failure recovery"); clean();
    std::puts("owner_readiness_failure=1 unpublished=1 recovered=1");
}
void cleanup_case() {
    Fixture fixture;
    const auto live = live_allocations.load(), peers = peer_frees.load();
    const auto threads = resources("/proc/self/task");
    const auto fds=resources("/proc/self/fd");
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "cleanup pressure open");
    cleanup_pressure = true;
    const auto result = wgc_close(handle.value);
    cleanup_pressure = false;
    check(result == WGC_OK && peer_frees == peers + 1 && live_allocations == live && resources("/proc/self/fd") == fds,
          "cleanup pressure immediate engine resources"); clean();
    check(thread_observer::proc_baseline(threads,"cleanup-pressure"),"cleanup pressure joins or proc baseline");
    check(cleanup_failures > 0, "cleanup fault did not execute");
    Handle next; check(wgc_open(&fixture.config.config, &next.value) == WGC_OK, "cleanup pressure new generation");
    cleanup_pressure = true;
    const auto next_result = wgc_close(next.value);
    cleanup_pressure = false;
    check(next_result == WGC_OK && snapshot(handle.value).state == WGC_STATE_CLOSED && live_allocations == live &&
          resources("/proc/self/fd") == fds, "cleanup pressure new generation immediate baseline"); clean();
    check(thread_observer::proc_baseline(threads,"cleanup-new-generation"),"new generation joins or proc baseline");
    std::printf("close_allocation_failures=%u peer_wiped=1 threads_joined=1 allocation_baseline=1 new_generation=1\n", cleanup_failures.load());
}
void draining_case(std::string_view mode) {
    Fixture fixture; monitor = true; hold_submit = true;
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "drain open");
    const auto old_hooks = hooks;
    post(1);
    std::atomic<bool> completed{};
    wgc_error result = WGC_INTERNAL;
    std::thread closer;
    struct Cleanup {
        std::thread& thread;
        ~Cleanup() { submit_hold.release(); tun_hold.release(); if (thread.joinable()) thread.join(); }
    } cleanup{closer};
    check(submit_hold.await(), "submit did not enter");
    fault_wait = mode == "gate-wait"; fault_signal = mode == "gate-signal"; fault_clock = mode == "gate-clock";
    closer = std::thread([&] { result = wgc_close(handle.value); completed = true; });
    check(until([] { return gate_waits.load() != 0; }), "close did not drain gate");
    check(!completed, "close skipped admitted submit");
    submit_hold.release(); closer.join();
    const bool fault = fault_wait || fault_signal || fault_clock;
    check(result == (fault ? WGC_INTERNAL : WGC_OK), "drain terminal mapping");
    check(!blocked_gate_locks, "submit used blocking mutex");
    hold_submit = false; fault_wait = false; fault_signal = false; fault_clock = false;
    Handle next; check(wgc_open(&fixture.config.config, &next.value) == WGC_OK, "reopen after drain");
    const auto before = submits.load();
    check(old_hooks.transmit(old_hooks.context, {}) == Status::closed && submits == before, "late old-generation submit");
    check(wgc_close(next.value) == WGC_OK && snapshot(handle.value).state == WGC_STATE_CLOSED, "old generation state"); clean();
    std::puts("held_submit=1 close_waited=1 old_generation_rejected=1 blocking_submit_mutexes=0");
}
void delayed_case() {
    Fixture fixture; proxy_read = true;
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "delayed open");
    check(until([] { return tun_entered.load() != 0; }), "TUN reader entry precondition");
    std::atomic<bool> completed{}; wgc_error result = WGC_INTERNAL;
    std::thread closer([&] { result = wgc_close(handle.value); completed = true; });
    struct Cleanup { std::thread& thread; ~Cleanup() { tun_hold.release(); if (thread.joinable()) thread.join(); } } cleanup{closer};
    check(tun_hold.await(), "canceled callback did not reach return");
    check(!completed, "close freed callback context before join");
    Handle other; check(wgc_open(&fixture.config.config, &other.value) == WGC_BUSY && !other.value, "slot reused with held callback");
    tun_hold.release(); closer.join(); proxy_read = false;
    check(result == WGC_OK, "delayed close result");
    check(wgc_open(&fixture.config.config, &other.value) == WGC_OK && wgc_close(other.value) == WGC_OK, "delayed reopen"); clean();
    std::puts("held_engine_callback=1 slot_busy_until_join=1 settled_before_reopen=1");
}
std::atomic<int> client_socket{-1};
void loss_case() {
    Fixture fixture;
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "loss open");
    const auto wipes = wipe96.load(); lost = true;
    sockaddr_in local{}; socklen_t length = sizeof(local);
    check(getsockname(client_socket.load(), reinterpret_cast<sockaddr*>(&local), &length) == 0, "client tuple");
    const unsigned char byte = 0;
    check(sendto(fixture.socket, &byte, 1, 0, reinterpret_cast<sockaddr*>(&local), length) == 1, "loss wake");
    check(until([&] { return snapshot(handle.value).terminal_error == WGC_CLOSED; }), "live bind closed swallowed");
    check(wgc_cancel(handle.value) == WGC_OK && snapshot(handle.value).terminal_error == WGC_CLOSED, "cancel overwrote failure");
    check(wgc_close(handle.value) == WGC_CLOSED && wipe96 == wipes + 1, "terminal close skipped wipe"); lost = false;
    Handle next; check(wgc_open(&fixture.config.config, &next.value) == WGC_OK && wgc_close(next.value) == WGC_OK, "loss reopen"); clean();
    std::puts("lost_bind_terminal_closed=1 terminal_snapshot_wipe=1 explicit_reopen=1");
}
void late_loss_case() {
    Fixture fixture;
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "late loss open");
    check(until([] { return receives_entered.load() != 0; }), "late receive precondition");
    const auto wipes = wipe96.load(); late_loss = true;
    check(wgc_close(handle.value) == WGC_CLOSED && snapshot(handle.value).terminal_error == WGC_CLOSED &&
          wipe96 == wipes + 1, "last callback cause or wipe lost");
    late_loss = false;
    Handle next; check(wgc_open(&fixture.config.config, &next.value) == WGC_OK && wgc_close(next.value) == WGC_OK,
          "late loss fresh open"); clean();
    std::puts("final_joined_receive_closed=1 retained_terminal=1 snapshot_wiped=1 reopened=1");
}
void stack_case(bool gap) {
    Fixture fixture; monitor = true;
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "stack lifetime open");
    post(gap ? 3 : 2);
    check(until([] { return callbacks.load() == 1; }), "owner setup command");
    if (gap) {
        clock_gap = 60LL * 24 * 60 * 60; // simulated suspended monotonic gap
        post(5); // explicit host resume; observe an owner clock read and turn
        check(until([] { return owner_gap_reads.load() > 0 && resumed.load(); }), "owner did not observe suspend gap");
        check(wgc_cancel(handle.value) == WGC_OK, "suspend cancellation");
    }
    check(wgc_close(handle.value) == WGC_OK && lifetime_pcb_count() == 0, "old stack PCBs remain");
    const auto old_callbacks = callbacks.load();
    Handle next; check(wgc_open(&fixture.config.config, &next.value) == WGC_OK, "stack fresh open");
    check(lifetime_pcb_count() == 0 && callbacks == old_callbacks, "old timer or PCB reached new generation");
    check(wgc_close(next.value) == WGC_OK, "stack fresh close"); clock_gap = 0; clean();
    std::puts(gap ? "suspend_gap_days=60 canceled=1 old_timer_callbacks=0 fresh_reopen=1" : "seeded_pcb_lists=4 purged_before_reopen=1");
}
void self_case() {
    Fixture fixture; monitor = true;
    Handle handle; check(wgc_open(&fixture.config.config, &handle.value) == WGC_OK, "self-close setup");
    current_handle = handle.value; post(4);
    check(until([] { return callbacks.load() == 1; }) && self_denied, "self-join not rejected");
    check(wgc_close(handle.value) == WGC_OK, "control close after self denial"); clean();
    std::puts("owner_self_close_denied=1 owner_self_cancel_denied=1 control_close=1");
}
}
extern "C" void* __real_calloc(std::size_t, std::size_t);
extern "C" void* __wrap_calloc(std::size_t count, std::size_t size) {
    if (cleanup_pressure) { ++cleanup_failures; return nullptr; }
    if (fail_peer_queue && size == lifetime_queue_size() && peer_frees == 0) {
        for (auto& item : allocations) if (item.secret == 1 && item.pointer.load() != nullptr && item.pointer.load() != reinterpret_cast<void*>(1)) {
            fail_peer_queue = false; return nullptr;
        }
    }
    void* value = __real_calloc(count, size);
    record(value, count * size, size == lifetime_peer_size() ? 1U : 0U); return value;
}
extern "C" int __real_posix_memalign(void**, std::size_t, std::size_t);
extern "C" int __wrap_posix_memalign(void** out, std::size_t alignment, std::size_t size) {
    const auto result = __real_posix_memalign(out, alignment, size);
    if (!result) record(*out, size, size == lifetime_device_size() ? 2U : 0U);
    return result;
}
extern "C" void __real_free(void*);
extern "C" void __wrap_free(void* value) { releasing(value); __real_free(value); }
extern "C" void __real_wgc_private_sodium_memzero(void*, std::size_t);
extern "C" void __wrap_wgc_private_sodium_memzero(void* value, std::size_t size) {
    __real_wgc_private_sodium_memzero(value, size); if (size == 96) ++wipe96;
}
extern "C" int __wrap_pthread_create(pthread_t* out, const pthread_attr_t* attr, void*(*entry)(void*), void* context) {
    // Owner, then rate limiter; the third creation is the first peer timer.
    if (fail_timer && ++thread_calls == 3) return thread_observer::rejected_create(EAGAIN);
    return thread_observer::create(out, attr, entry, context);
}
extern "C" Status __real__ZN3wgc5Owner5startERKNS_10ConfigViewENS_14OwnerCallbacksE(Owner*, const ConfigView&, OwnerCallbacks);
extern "C" Status __wrap__ZN3wgc5Owner5startERKNS_10ConfigViewENS_14OwnerCallbacksE(Owner* owner, const ConfigView& config, OwnerCallbacks callbacks_value) {
    hooks = callbacks_value; stack_owner = owner;
    if (monitor) callbacks_value.command = command;
    return __real__ZN3wgc5Owner5startERKNS_10ConfigViewENS_14OwnerCallbacksE(owner, config, callbacks_value);
}
extern "C" bool __real__ZNK3wgc5Owner5readyEv(const Owner*);
extern "C" bool __wrap__ZNK3wgc5Owner5readyEv(const Owner* owner) { return !fail_ready && __real__ZNK3wgc5Owner5readyEv(owner); }
extern "C" Status __real__ZN3wgc6Engine6submitENS_6PacketE(Engine*, Packet);
extern "C" Status __wrap__ZN3wgc6Engine6submitENS_6PacketE(Engine* engine, Packet packet) {
    ++submits; in_submit = true;
    if (hold_submit) submit_hold.pause();
    const auto result = __real__ZN3wgc6Engine6submitENS_6PacketE(engine, std::move(packet));
    in_submit = false; return result;
}
extern "C" Status __real__ZN3wgc8platform5Event10initializeEv(platform::Event*);
extern "C" Status __wrap__ZN3wgc8platform5Event10initializeEv(platform::Event* event) {
    platform::Event* empty{}; (void)gate_event.compare_exchange_strong(empty, event);
    return __real__ZN3wgc8platform5Event10initializeEv(event);
}
extern "C" Status __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(platform::Event*, Deadline, const platform::Cancellation&);
extern "C" Status __wrap__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(platform::Event* event, Deadline deadline, const platform::Cancellation& cancel) {
    if (event == gate_event) { ++gate_waits; if (fault_wait) return Status::system_error; }
    return __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(event, deadline, cancel);
}
extern "C" Status __real__ZN3wgc8platform5Event6signalEv(platform::Event*);
extern "C" Status __wrap__ZN3wgc8platform5Event6signalEv(platform::Event* event) {
    return event == gate_event && fault_signal ? Status::system_error : __real__ZN3wgc8platform5Event6signalEv(event);
}
extern "C" Status __real__ZN3wgc8platform5Mutex4lockEv(platform::Mutex*);
extern "C" Status __real__ZN3wgc8platform5Clock10initializeEv(platform::Clock*);
extern "C" Status __wrap__ZN3wgc8platform5Clock10initializeEv(platform::Clock* clock) {
    platform::Clock* empty{}; (void)gate_clock.compare_exchange_strong(empty, clock);
    return __real__ZN3wgc8platform5Clock10initializeEv(clock);
}
extern "C" Status __real__ZNK3wgc8platform5Clock3nowERNS_8DeadlineE(const platform::Clock*, Deadline&);
extern "C" Status __wrap__ZNK3wgc8platform5Clock3nowERNS_8DeadlineE(const platform::Clock* clock, Deadline& out) {
    if (clock == gate_clock && fault_clock) { ++gate_waits; out = {}; return Status::system_error; }
    return __real__ZNK3wgc8platform5Clock3nowERNS_8DeadlineE(clock, out);
}
extern "C" Status __wrap__ZN3wgc8platform5Mutex4lockEv(platform::Mutex* mutex) {
    if (in_submit) ++blocked_gate_locks;
    return __real__ZN3wgc8platform5Mutex4lockEv(mutex);
}
extern "C" int __real_wgc_engine_create(wgc_engine_device**, const void*, const void*);
extern "C" int __wrap_wgc_engine_create(wgc_engine_device** out, const void* tun, const void* bind) {
    ++creates; return __real_wgc_engine_create(out, proxy_read ? lifetime_proxy_tun(tun) : tun, bind);
}
extern "C" void lifetime_after_tun_read(void) { if (proxy_read) tun_hold.pause(); }
extern "C" void lifetime_before_tun_read(void) { ++tun_entered; }
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    const auto value = __real_socket(family, type, protocol); client_socket = value; return value;
}
extern "C" Status __real__ZN3wgc8platform3Udp7receiveESt4spanISt4byteLm18446744073709551615EERmNS_8DeadlineERKNS0_12CancellationE(
    platform::Udp*, std::span<std::byte>, std::size_t&, Deadline, const platform::Cancellation&);
extern "C" Status __wrap__ZN3wgc8platform3Udp7receiveESt4spanISt4byteLm18446744073709551615EERmNS_8DeadlineERKNS0_12CancellationE(
    platform::Udp* udp, std::span<std::byte> bytes, std::size_t& size, Deadline deadline, const platform::Cancellation& cancel) {
    ++receives_entered;
    const auto result = __real__ZN3wgc8platform3Udp7receiveESt4spanISt4byteLm18446744073709551615EERmNS_8DeadlineERKNS0_12CancellationE(udp, bytes, size, deadline, cancel);
    if (lost || (late_loss && result == Status::cancelled)) { size = 0; return Status::closed; } return result;
}
extern "C" int __real_clock_gettime(clockid_t, timespec*);
extern "C" int __wrap_clock_gettime(clockid_t kind, timespec* value) {
    const auto result = __real_clock_gettime(kind, value);
    if (!result && kind == CLOCK_MONOTONIC) {
        value->tv_sec += clock_gap.load();
        if (clock_gap && Owner::on_stack_thread()) ++owner_gap_reads;
    }
    return result;
}
int main(int argc, char** argv) {
    try {
        // Initialize sanitizer-owned helper threads before the OS baseline.
        check(test_quiescence::warm_runtime(), "runtime warmup task settlement");
        check(argc == 2, "case argument"); const std::string_view mode = argv[1];
        if (mode == "join-control") check(thread_observer::missing_join_control(),"missing join was not rejected");
        else if (mode == "cycles") cycles_case();
        else if (mode == "concurrent-close") concurrent_case();
        else if (mode == "failed-peer-queue") failed_case(true);
        else if (mode == "failed-peer-timer") failed_case(false);
        else if (mode == "readiness") readiness_case();
        else if (mode == "cleanup-pressure") cleanup_case();
        else if (mode == "delayed") delayed_case();
        else if (mode == "loss") loss_case();
        else if (mode == "late-loss") late_loss_case();
        else if (mode == "stack") stack_case(false);
        else if (mode == "suspend") stack_case(true);
        else if (mode == "self") self_case();
        else draining_case(mode);
        check(!live_allocations, "allocation owners remain at process boundary"); clean();
        check(thread_observer::all_joined(),"successful pthread create has no successful join");
        const auto threads=thread_observer::counts();
        std::printf("pthread_created=%llu pthread_joined=%llu failed_creates=%llu join_errors=%llu\n",
            static_cast<unsigned long long>(threads.created),static_cast<unsigned long long>(threads.joined),
            static_cast<unsigned long long>(threads.failed_creates),static_cast<unsigned long long>(threads.join_errors));
        return 0;
    } catch (const std::exception& cause) { submit_hold.release(); tun_hold.release(); std::fprintf(stderr, "teardown failure: %s\n", cause.what()); return 1; }
}
