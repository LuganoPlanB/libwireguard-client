// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "../stress/quiescence.hpp"
#include "engine_bridge.h"
#include "peer.h"
#include "thread_observer.hpp"
#include "../api/config_fixture.h"
#include <atomic>
#include <array>
#include <barrier>
#include <chrono>
#include <cstring>
#include <cstdio>
#include <filesystem>
#include <new>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>
#include <cerrno>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
void require(bool okay, const char* message) { if (!okay) throw std::runtime_error(message); }
std::atomic<int> fault_kind{}, fault_position{}, fault_calls{};
bool fail(int kind) noexcept {
    return fault_kind.load() == kind && ++fault_calls == fault_position.load();
}
struct Handle {
    wgc_tunnel* value{};
    ~Handle() { wgc_release(value); }
};
struct Fixture {
    test_identity client{}, server{};
    config_fixture values{};
    pid_t child{-1}; int stop{-1};
    explicit Fixture(bool silent = false, bool psk = false) {
        require(test_identity_generate(&client) == 0 && test_identity_generate(&server) == 0, "disposable identity setup");
        config_fixture_init(&values);
        std::memcpy(values.private_key, client.private_key, 32);
        std::memcpy(values.peer_key, server.public_key, 32);
        values.config.keepalive_seconds = 1; values.config.resolver = nullptr;
        if (psk) { values.config.preshared_key = values.psk; values.config.preshared_key_size = 32; }
        int ready[2], stopping[2];
        require(pipe(ready) == 0 && pipe(stopping) == 0, "peer pipes");
        child = fork();
        require(child >= 0, "peer process");
        if (child == 0) {
            close(ready[0]); close(stopping[1]);
            const int result = test_peer_run(&server, client.public_key, psk ? values.psk : nullptr,
                ready[1], stopping[0], silent ? 1 : 0);
            test_identity_wipe(&client, sizeof(client)); test_identity_wipe(&server, sizeof(server));
            test_identity_wipe(&values, sizeof(values)); _exit(result);
        }
        close(ready[1]); close(stopping[0]); stop = stopping[1];
        pollfd observed{ready[0], POLLIN, 0};
        const auto available = poll(&observed, 1, 5000);
        std::uint16_t port{};
        const auto received = available > 0 ? read(ready[0], &port, sizeof(port)) : -1;
        close(ready[0]);
        if (received != sizeof(port) || !port) { finish(); throw std::runtime_error("peer startup deadline"); }
        values.config.peer.port = port;
    }
    void finish() noexcept {
        if (stop >= 0) { close(stop); stop = -1; }
        if (child > 0) {
            int status{};
            // CTest watchdog also bounds a failed child cleanup.
            (void)waitpid(child, &status, 0); child = -1;
        }
    }
    ~Fixture() {
        finish(); test_identity_wipe(&client, sizeof(client)); test_identity_wipe(&server, sizeof(server));
        test_identity_wipe(&values, sizeof(values));
    }
};
wgc_tunnel_status status(wgc_tunnel* handle) {
    wgc_tunnel_status value{}; value.size = sizeof(value); value.version = WGC_ABI_VERSION;
    require(wgc_status(handle, &value) == WGC_OK, "status result"); return value;
}
bool wait_auth(wgc_tunnel* handle, bool expected, unsigned milliseconds) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::milliseconds(milliseconds);
    do {
        if ((status(handle).authenticated != 0) == expected) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    } while (std::chrono::steady_clock::now() < end);
    return false;
}
std::size_t count(const char* path) {
    std::size_t result{}; for (const auto& entry : std::filesystem::directory_iterator(path)) { (void)entry; ++result; } return result;
}
void peer_case(std::string_view mode) {
    Fixture fixture(mode == "silent", mode == "psk");
    if (mode == "wrong-key") {
        test_identity other{}; require(test_identity_generate(&other) == 0, "wrong identity");
        std::memcpy(fixture.values.peer_key, other.public_key, 32); test_identity_wipe(&other, sizeof(other));
    }
    Handle handle;
    require(wgc_open(&fixture.values.config, &handle.value) == WGC_OK && handle.value, "open ready");
    require(status(handle.value).state == WGC_STATE_OPEN, "local readiness");
    Handle other;
    require(wgc_open(&fixture.values.config, &other.value) == WGC_BUSY && !other.value, "sole slot");
    const bool success = mode == "handshake" || mode == "psk";
    if (success) {
        require(wait_auth(handle.value, true, 6000), "handshake not observed");
        const auto value = status(handle.value);
        require(value.transmitted_bytes > 0 && value.received_bytes > 0 && value.terminal_error == WGC_OK, "handshake counters");
    } else {
        require(!wait_auth(handle.value, true, 1800), "silent or wrong peer authenticated");
        require(status(handle.value).received_bytes == 0, "unauthenticated receive counter");
    }
    require(wgc_cancel(handle.value) == WGC_OK, "cancel");
    require(status(handle.value).terminal_error == WGC_CANCELED, "sticky cancellation");
    require(wgc_close(handle.value) == WGC_OK, "close");
    require(status(handle.value).state == WGC_STATE_CLOSED, "closed status");
    require(wgc_close(handle.value) == WGC_OK, "repeat close");
    require(status(handle.value).authenticated == (success ? 1U : 0U), "generation handshake retained");
    std::printf("case=%.*s open=1 busy=1 handshake=%u closed=1\n", static_cast<int>(mode.size()), mode.data(), success ? 1U : 0U);
}
void layout_case() {
    static_assert(offsetof(wgc_tunnel_status, transmitted_bytes) == 16);
    static_assert(offsetof(wgc_tunnel_status, received_bytes) == 24);
    static_assert(offsetof(wgc_tunnel_status, authenticated) == 32);
    static_assert(sizeof(wgc_tunnel_status) == 40);
    for (std::uint32_t size : {0U, 7U, 8U, 32U, 39U, 41U}) {
        wgc_tunnel_status value; std::memset(&value, 0x5a, sizeof(value));
        value.size = size; value.version = WGC_ABI_VERSION;
        const auto before = value;
        require(wgc_status(nullptr, &value) == WGC_UNSUPPORTED && std::memcmp(&before, &value, sizeof(value)) == 0, "layout modified");
    }
    wgc_tunnel_status value; std::memset(&value, 0x5a, sizeof(value));
    value.size = sizeof(value); value.version = 2;
    const auto before = value;
    require(wgc_status(nullptr, &value) == WGC_UNSUPPORTED && std::memcmp(&before, &value, sizeof(value)) == 0, "version modified");
    value.version = WGC_ABI_VERSION;
    require(wgc_status(nullptr, &value) == WGC_INVALID && value.state == 0 && value.authenticated == 0, "valid output reset");
    wgc_tunnel* invalid = reinterpret_cast<wgc_tunnel*>(1);
    require(wgc_open(nullptr, &invalid) == WGC_INVALID && !invalid, "invalid open output");
    require(wgc_close(nullptr) == WGC_INVALID && wgc_cancel(nullptr) == WGC_INVALID, "null controls");
    wgc_release(nullptr);
    Fixture fixture(true);
    config_fixture_ipv6(&fixture.values);
    require(wgc_open(&fixture.values.config, &invalid) == WGC_OK && invalid, "static IPv6 owner");
    require(wgc_close(invalid) == WGC_OK, "static IPv6 close"); wgc_release(invalid);
    std::puts("layout_cases=7 null_controls=4 ipv6_opened=1");
}
void concurrent_case() {
    Fixture fixture(true);
    std::array<Handle, 8> handles;
    std::array<wgc_error, 8> results{};
    std::barrier start(9);
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < 8; ++i) threads.emplace_back([&, i] {
        start.arrive_and_wait(); results[i] = wgc_open(&fixture.values.config, &handles[i].value);
    });
    start.arrive_and_wait(); for (auto& thread : threads) thread.join();
    unsigned opened{}, busy{};
    for (std::size_t i = 0; i < 8; ++i) {
        opened += results[i] == WGC_OK && handles[i].value;
        busy += results[i] == WGC_BUSY && !handles[i].value;
    }
    require(opened == 1 && busy == 7, "concurrent slot");
    std::puts("concurrent_opens=8 ready=1 busy=7");
}
void failure_case(int kind) {
    Fixture fixture(true);
    const auto descriptors = count("/proc/self/fd"), tasks = count("/proc/self/task");
    unsigned positions{};
    for (int position = 1; position < 128; ++position) {
        fault_calls = 0; fault_position = position; fault_kind = kind;
        Handle handle;
        const auto result = wgc_open(&fixture.values.config, &handle.value);
        fault_kind = 0;
        const auto calls = fault_calls.load();
        if (calls < position) {
            require(result == WGC_OK && handle.value, "unfaulted startup");
            require(wgc_close(handle.value) == WGC_OK, "unfaulted close"); break;
        }
        ++positions;
        require(result == WGC_RESOURCE && !handle.value, "fault mapping or handle publication");
        require(count("/proc/self/fd") == descriptors, "startup descriptors survived");
        require(thread_observer::proc_baseline(tasks,"failed-startup"), "startup thread joins or proc baseline");
        Handle recovered;
        require(wgc_open(&fixture.values.config, &recovered.value) == WGC_OK, "failed slot not released");
        require(wgc_close(recovered.value) == WGC_OK, "recovery close");
        require(count("/proc/self/fd") == descriptors, "recovery descriptors");
        require(thread_observer::proc_baseline(tasks,"startup-recovery"), "recovery joins or proc baseline");
    }
    require(positions > 0, "fault selector did not execute");
    require(count("/proc/self/fd") == descriptors, "descriptor baseline");
    require(thread_observer::proc_baseline(tasks,"startup-final"), "thread baseline");
    std::printf("fault_kind=%d failed_positions=%u recovered=%u\n", kind, positions, positions);
}
}
extern "C" int __real_eventfd(unsigned, int);
extern "C" int __wrap_eventfd(unsigned value, int flags) {
    if (fail(1)) { errno = EMFILE; return -1; } return __real_eventfd(value, flags);
}
extern "C" int __wrap_pthread_create(pthread_t* thread, const pthread_attr_t* attr, void*(*entry)(void*), void* ctx) {
    if (fail(2)) return thread_observer::rejected_create(EAGAIN);
    return thread_observer::create(thread, attr, entry, ctx);
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    if (fail(3)) { errno = EMFILE; return -1; } return __real_socket(family, type, protocol);
}
extern "C" int __real_wgc_engine_create(wgc_engine_device**, const void*, const void*);
extern "C" int __wrap_wgc_engine_create(wgc_engine_device** out, const void* tun, const void* bind) {
    const auto result = __real_wgc_engine_create(out, tun, bind); return result == 0 && fail(4) ? 1 : result;
}
extern "C" int __real_wgc_engine_configure(wgc_engine_device*, const wgc_engine_config*);
extern "C" int __wrap_wgc_engine_configure(wgc_engine_device* device, const wgc_engine_config* config) {
    const auto result = __real_wgc_engine_configure(device, config); return result == 0 && fail(5) ? 1 : result;
}
extern "C" int __real_wgc_engine_up(wgc_engine_device*);
extern "C" int __wrap_wgc_engine_up(wgc_engine_device* device) {
    const auto result = __real_wgc_engine_up(device); return result == 0 && fail(6) ? 1 : result;
}
extern "C" void* __real__Znwm(std::size_t);
extern "C" void* __wrap__Znwm(std::size_t size) {
    if (fail(7)) throw std::bad_alloc();
    return __real__Znwm(size);
}
extern "C" void* __real__Znam(std::size_t);
extern "C" void* __wrap__Znam(std::size_t size) {
    if (fail(7)) throw std::bad_alloc();
    return __real__Znam(size);
}
int main(int argc, char** argv) {
    try {
        // Establish sanitizer-owned helper threads before resource baselines.
        require(test_quiescence::warm_runtime(), "runtime warmup task settlement");
        require(argc == 2, "case argument"); const std::string_view mode = argv[1];
        if (mode == "join-control") require(thread_observer::missing_join_control(),"missing join was not rejected");
        else if (mode == "layout") layout_case();
        else if (mode == "concurrent") concurrent_case();
        else if (mode.starts_with("failure-")) failure_case(argv[1][8] - '0');
        else peer_case(mode);
        require(thread_observer::all_joined(),"successful pthread create has no successful join");
        const auto threads=thread_observer::counts();
        std::printf("pthread_created=%llu pthread_joined=%llu failed_creates=%llu join_errors=%llu\n",
            static_cast<unsigned long long>(threads.created),static_cast<unsigned long long>(threads.joined),
            static_cast<unsigned long long>(threads.failed_creates),static_cast<unsigned long long>(threads.join_errors));
        return 0;
    } catch (const std::exception& failure) { std::fprintf(stderr, "lifecycle failure: %s\n", failure.what()); return 1; }
}
