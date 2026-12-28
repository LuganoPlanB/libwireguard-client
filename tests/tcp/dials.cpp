// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "echo_peer.h"
#include "internal/tunnel.hpp"
#include "internal/runtime.hpp"
#include "internal/api_handles.hpp"
#include "stream.hpp"
#include "../api/config_fixture.h"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/tcp.h"
}
static_assert(TCP_QUEUE_OOSEQ == 0);
static_assert(LWIP_SOCKET == 0 && LWIP_NETCONN == 0 && LWIP_DNS == 0 && LWIP_IPV6 == 1);
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>
#include <array>
#include <filesystem>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

extern "C" wgc_error wgc_numeric_echo(const wgc_config*);
namespace {
void require(bool okay, const char* message) { if (!okay) throw std::runtime_error(message); }
std::atomic<unsigned> tcp_attempts{}, connects{}, sockets{};
std::mutex observation_mutex;
std::condition_variable observation;
bool connecting{};
bool leave_waiting{}, release_leave{}, close_waiting{};
bool read_waiting{};
bool notify_waiting{}, release_notify{}, callback_enabled{}, callback_waiting{}, release_callback{}, callback_finished{}, dial_finished{};
bool ready_waiting{}, release_ready{};
bool ready_callback{}, ready_callback_ok{}, ready_guard_expired{};
bool expiry_waiting{}, release_expiry{};
tcp_connected_fn original_connected{};
std::atomic<int> signal_fault{}, signal_failures{};
thread_local bool hold_leave{}, observe_close_wait{}, after_cancel{}, observe_read_wait{}, faulting_signals{};
thread_local bool hold_notification{}, inside_end_call{}, hold_ready{}, hold_expiry{};
thread_local bool hold_control{};
thread_local bool observe_limit_retry{};
thread_local bool reported_limit_retry{};
std::atomic<unsigned> limit_retry_count{}, limit_returned{};
thread_local std::chrono::steady_clock::time_point expiry_not_before{};
std::atomic<bool> hold_connect{};
bool limit_held{}, release_limit{}, limit_finished{}, limit_retry_waiting{};
struct LimitThreads {
    std::vector<std::thread> threads;
    ~LimitThreads() {
        { std::lock_guard lock(observation_mutex); release_limit = release_expiry = true; observation.notify_all(); }
        for (auto& thread : threads) if (thread.joinable()) thread.join();
    }
};
void hold_limit() {
    std::unique_lock lock(observation_mutex); limit_held = true; observation.notify_all();
    (void)observation.wait_for(lock, std::chrono::seconds(5), [] { return release_limit; });
}
err_t connected_gate(void* argument, tcp_pcb* pcb, err_t error) {
    tcp_connected_fn callback;
    {
        std::unique_lock lock(observation_mutex); callback_waiting = true; observation.notify_all();
        if (!ready_callback)
            (void)observation.wait_for(lock, std::chrono::seconds(5), [] { return release_callback; });
        callback = original_connected;
    }
    const auto result = callback(argument, pcb, error);
    { std::lock_guard lock(observation_mutex); callback_finished = true;
      ready_callback_ok = error == ERR_OK && result == ERR_OK; observation.notify_all(); }
    return result;
}
struct Fixture {
    test_identity client{}, server{};
    config_fixture values{};
    pid_t child{-1}; int stop{-1};
    explicit Fixture(bool reorder = false) {
        try {
        require(test_identity_generate(&client) == 0 && test_identity_generate(&server) == 0, "ephemeral identities");
        config_fixture_init(&values); values.config.resolver = nullptr;
        std::memcpy(values.private_key, client.private_key, 32); std::memcpy(values.peer_key, server.public_key, 32);
        int ready[2], stopping[2]; require(pipe(ready) == 0 && pipe(stopping) == 0, "peer pipes");
        child = fork(); require(child >= 0, "peer process");
        if (!child) {
            close(ready[0]); close(stopping[1]);
            const auto code = echo_peer_run(&server, client.public_key, ready[1], stopping[0], reorder ? 1 : 0);
            test_identity_wipe(&client, sizeof(client)); test_identity_wipe(&server, sizeof(server));
            test_identity_wipe(&values, sizeof(values)); _exit(code);
        }
        close(ready[1]); close(stopping[0]); stop = stopping[1];
        pollfd observed{ready[0], POLLIN, 0}; std::uint16_t port{};
        auto count = poll(&observed, 1, 5000) > 0 ? read(ready[0], &port, sizeof(port)) : -1;
        close(ready[0]); require(count == sizeof(port) && port, "peer ready deadline"); values.config.peer.port = port;
        tcp_attempts = 0; connects = 0; sockets = 0;
        } catch (...) { cleanup(); throw; }
    }
    void cleanup() noexcept {
        if (stop >= 0) close(stop);
        if (child > 0) { int status{}; (void)waitpid(child, &status, 0); }
        test_identity_wipe(&client, sizeof(client)); test_identity_wipe(&server, sizeof(server));
        test_identity_wipe(&values, sizeof(values));
    }
    ~Fixture() { cleanup(); }
    void finish() {
        close(stop); stop = -1; int status{};
        require(waitpid(child, &status, 0) == child, "peer settled"); child = -1;
        require(WIFEXITED(status) && WEXITSTATUS(status) == 0, "peer exit and injected reorder precondition");
    }
};
struct Handle { wgc_tunnel* value{}; ~Handle() { wgc_release(value); } };
std::size_t descriptors() { return static_cast<std::size_t>(std::distance(std::filesystem::directory_iterator("/proc/self/fd"), std::filesystem::directory_iterator{})); }
void run(std::string_view mode) {
    Fixture fixture(mode == "reorder");
    if (mode == "echo" || mode == "reorder") {
        for (int repeat = 0; repeat < 3; ++repeat) {
            const auto code = wgc_numeric_echo(&fixture.values.config);
            if (code != WGC_OK) std::fprintf(stderr, "echo_iteration=%d error=%d\n", repeat, code);
            require(code == WGC_OK, "4096-byte public echo");
        }
        require(sockets == 3 && connects == 3 && tcp_attempts == 0, "one UDP tuple per tunnel, no host TCP");
        fixture.finish();
        std::puts("echo_repetitions=3 bytes_each=4096 matched=3 authenticated=3 counter_advances=3 host_tcp=0"); return;
    }
    Handle handle; require(wgc_open(&fixture.values.config, &handle.value) == WGC_OK, "open");
    wgc_endpoint remote{{WGC_IPV4, {10,77,0,1}}, 8079, 0};
    wgc_stream* stream = reinterpret_cast<wgc_stream*>(1);
    wgc_error result{};
    unsigned expected_sockets = 1;
    if (mode.starts_with("limit-")) {
        using namespace std::chrono_literals;
        const auto target = remote;
        remote.address.octets[3] = 99;
        wgc_stream* probe{}; wgc_error held_result{}, interrupt_result{}, probe_result{};
        std::array<wgc_error, 33> batch_results{};
        std::array<wgc_stream*, 33> batch_handles{};
        struct Probe { wgc_stream*& value; ~Probe() { wgc_stream_release(value); } } probe_guard{probe};
        wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
        LimitThreads threads;
        if (mode == "limit-control") {
            threads.threads.emplace_back([&] { hold_control = true; held_result = wgc_status(handle.value, &status); });
        } else if (mode == "limit-slots" || mode == "limit-cancel" || mode == "limit-close" || mode == "limit-budget") {
            hold_connect = true;
            threads.threads.emplace_back([&] { probe_result = wgc_dial(handle.value, &target, 6000000000, &probe); });
        } else {
            hold_connect = true;
            threads.threads.emplace_back([&] {
                hold_expiry = mode == "limit-expiry";
                expiry_not_before = std::chrono::steady_clock::now() + 50ms;
                held_result = wgc_dial(handle.value, &remote, 50000000, &stream);
                { std::lock_guard lock(observation_mutex); limit_finished = true; observation.notify_all(); }
            });
        }
        bool held;
        { std::unique_lock lock(observation_mutex); held = observation.wait_for(lock, 2s, [] { return limit_held; }); }
        require(held, "controlled owner/control mutex is actually held");
        for (auto timeout : {UINT64_C(0), UINT64_C(50000000)}) {
            wgc_stream* failed = reinterpret_cast<wgc_stream*>(1);
            const auto before = std::chrono::steady_clock::now();
            require(wgc_dial(handle.value, &remote, timeout, &failed) == WGC_TIMEOUT && !failed, "held admission returns timeout with NULL output");
            const auto elapsed = std::chrono::steady_clock::now() - before;
            require(elapsed < 250ms && (!timeout || elapsed >= 50ms), "one dial deadline covers all mutex admission");
        }
        if (mode == "limit-expiry") {
            bool expired;
            { std::unique_lock lock(observation_mutex); expired = observation.wait_for(lock, 2s, [] { return expiry_waiting; }); release_expiry = true; observation.notify_all(); }
            require(expired, "expired dial native wait held before result handling");
        }
        if (mode == "limit-connect" || mode == "limit-expiry") {
            bool finished;
            { std::unique_lock lock(observation_mutex); finished = observation.wait_for(lock, 1s, [] { return limit_finished; }); }
            require(finished && held_result == WGC_TIMEOUT && !stream, "dial completion does not reacquire held owner stream mutex");
        }
        if (mode == "limit-budget") {
            const auto baseline = descriptors();
            for (std::size_t i = 0; i < batch_results.size(); ++i)
                threads.threads.emplace_back([&, i] {
                    observe_limit_retry = true;
                    batch_results[i] = wgc_dial(handle.value, &remote, 6000000000, &batch_handles[i]);
                    { std::lock_guard lock(observation_mutex); ++limit_returned; observation.notify_all(); }
                });
            bool saturated;
            { std::unique_lock lock(observation_mutex); saturated = observation.wait_for(lock, 2s, [] { return limit_retry_count == 32 && limit_returned == 1; }); }
            require(saturated && descriptors() == baseline + 64, "32 contending dial factories bound their temporary wake owners");
            threads.threads.emplace_back([&] { interrupt_result = wgc_cancel(handle.value); });
            bool settled;
            { std::unique_lock lock(observation_mutex); settled = observation.wait_for(lock, 2s, [] { return limit_returned == 33; }); }
            require(settled && descriptors() == baseline, "interrupted retry factories promptly release all temporary descriptors");
            unsigned resource = 0, canceled = 0;
            for (std::size_t i = 0; i < batch_results.size(); ++i) {
                require(!batch_handles[i], "contended factory failure leaves NULL output");
                resource += batch_results[i] == WGC_RESOURCE; canceled += batch_results[i] == WGC_CANCELED;
            }
            require(resource == 1 && canceled == 32, "bounded retry overload and interruption have exact outcomes");
        }
        if (mode == "limit-cancel" || mode == "limit-close") {
            threads.threads.emplace_back([&] {
                observe_limit_retry = true;
                held_result = wgc_dial(handle.value, &remote, 6000000000, &stream);
                { std::lock_guard lock(observation_mutex); limit_finished = true; observation.notify_all(); }
            });
            bool retrying;
            { std::unique_lock lock(observation_mutex); retrying = observation.wait_for(lock, 1s, [] { return limit_retry_waiting; }); }
            require(retrying, "dial actually retries held manager admission");
            threads.threads.emplace_back([&] { interrupt_result = mode == "limit-close" ? wgc_close(handle.value) : wgc_cancel(handle.value); });
            bool finished;
            { std::unique_lock lock(observation_mutex); finished = observation.wait_for(lock, 1s, [] { return limit_finished; }); }
            require(finished && held_result == WGC_CANCELED && !stream, "close/cancel interrupts dial retries without waiting for held manager");
        }
        { std::lock_guard lock(observation_mutex); release_limit = true; observation.notify_all(); }
        for (auto& thread : threads.threads) thread.join();
        if (mode == "limit-control") require(held_result == WGC_OK, "held status completed");
        if (mode == "limit-slots") require(probe_result == WGC_OK && probe, "held owner probe settles after manager release");
        if (mode == "limit-cancel" || mode == "limit-close" || mode == "limit-budget") require(probe_result == WGC_CANCELED && !probe, "held owner probe cannot publish success after interruption");
        wgc_stream_release(probe); probe = nullptr;
        if (mode == "limit-cancel" || mode == "limit-close" || mode == "limit-budget") {
            require(interrupt_result == WGC_OK && wgc_close(handle.value) == WGC_OK, "interrupted generation cleanup");
            Handle next; require(wgc_open(&fixture.values.config, &next.value) == WGC_OK, "retry fresh generation after interrupted admission");
            require(wgc_dial(next.value, &target, 6000000000, &stream) == WGC_OK && stream, "new generation dial after interrupted lock wait");
            wgc_stream_release(stream); expected_sockets = 2;
        } else {
        for (unsigned i = 0; i < 33; ++i) {
            wgc_stream* failed = reinterpret_cast<wgc_stream*>(1);
            require(wgc_dial(handle.value, &remote, 0, &failed) == WGC_TIMEOUT && !failed, "expired retries do not consume slots");
        }
        require(wgc_dial(handle.value, &target, 6000000000, &stream) == WGC_OK && stream, "real dial after held-lock expiry cleanup");
        wgc_stream_release(stream);
        }
    } else if (mode == "refused") {
        remote.port = 8080;
        result = wgc_dial(handle.value, &remote, 6000000000, &stream);
        require(result == WGC_RESET && !stream, "refused service returns reset and NULL");
    } else if (mode == "denied") {
        remote.address.octets[0] = 192;
        require(wgc_dial(handle.value, &remote, 1000000000, &stream) == WGC_DENIED && !stream, "denied destination");
        remote.address.family = WGC_IPV6;
        require(wgc_dial(handle.value, &remote, 1000000000, &stream) == WGC_DENIED && !stream, "missing IPv6 family denied");
        remote.address.family = 99;
        require(wgc_dial(handle.value, &remote, 1000000000, &stream) == WGC_INVALID && !stream, "unknown family");
    } else if (mode == "unreachable") {
        remote.address.octets[3] = 99;
        const auto start = std::chrono::steady_clock::now();
        require(wgc_dial(handle.value, &remote, 150000000, &stream) == WGC_TIMEOUT && !stream, "unreachable absolute deadline");
        require(std::chrono::steady_clock::now() - start < std::chrono::seconds(2), "finite dial");
        require(wgc_dial(handle.value, &remote, 0, &stream) == WGC_TIMEOUT && !stream, "zero timeout");
    } else if (mode == "cancel" || mode == "close") {
        remote.address.octets[3] = 99;
        { std::lock_guard lock(observation_mutex); connecting = false; }
        std::thread dialer([&] { result = wgc_dial(handle.value, &remote, 6000000000, &stream); });
        bool observed;
        { std::unique_lock lock(observation_mutex); observed = observation.wait_for(lock, std::chrono::seconds(2), [] { return connecting; }); }
        // Always release and settle the dialer before any assertion can throw.
        const auto control = mode == "cancel" ? wgc_cancel(handle.value) : wgc_close(handle.value);
        dialer.join();
        require(observed && control == WGC_OK, "observed in-flight connect and cleanup");
        require(result == WGC_CANCELED && !stream, "in-flight dial settled once with NULL");
    } else if (mode == "callback-timeout" || mode == "callback-cancel" || mode == "ready-cancel" ||
               mode == "ready-success" || mode == "ready-success-reject") {
        const bool success_control = mode == "ready-success" || mode == "ready-success-reject";
        const bool ready_case = mode == "ready-cancel" || success_control;
        // Own even an unexpected successful result before any assertion throws.
        auto* const untouched = reinterpret_cast<wgc_stream*>(1);
        stream = untouched;
        struct ReturnedStream {
            wgc_stream*& value; wgc_stream* sentinel;
            ~ReturnedStream() { if (value != sentinel) wgc_stream_release(value); }
        } returned{stream, untouched};
        {
            std::lock_guard lock(observation_mutex);
            callback_enabled = true;
            ready_callback = ready_case;
            ready_callback_ok = ready_guard_expired = false;
            callback_waiting = release_callback = callback_finished = dial_finished = false;
            ready_waiting = release_ready = false;
            expiry_waiting = release_expiry = false;
        }
        std::thread dialer([&] {
            hold_ready = ready_case;
            hold_expiry = mode == "callback-timeout";
            expiry_not_before = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            result = wgc_dial(handle.value, &remote, mode == "callback-timeout" ? 2000000000 : 6000000000, &stream);
            { std::lock_guard lock(observation_mutex); dial_finished = true; observation.notify_all(); }
        });
        bool observed;
        {
            std::unique_lock lock(observation_mutex);
            observed = observation.wait_for(lock, std::chrono::seconds(3), [&] {
                return ready_case ? ready_waiting : callback_waiting;
            });
        }
        auto canceled = WGC_OK;
        bool readiness_published = true, held_before_control = true;
        if (ready_case) {
            std::lock_guard lock(observation_mutex);
            readiness_published = callback_waiting && callback_finished && ready_callback_ok;
            held_before_control = !dial_finished && ready_waiting && !ready_guard_expired;
        }
        if (mode != "callback-timeout" && !success_control) canceled = wgc_cancel(handle.value);
        bool finished_while_held = true;
        bool expiry_observed = true;
        if (mode == "callback-timeout") {
            {
                std::unique_lock lock(observation_mutex);
                expiry_observed = observation.wait_for(lock, std::chrono::seconds(3), [] { return expiry_waiting; });
                // Deadline has expired, but its caller has not yet handled the
                // timeout. Deliver the late connected callback first.
                callback_enabled = false; release_callback = true; observation.notify_all();
                finished_while_held = observation.wait_for(lock, std::chrono::seconds(2), [] { return callback_finished; });
            }
        } else if (!ready_case) {
            std::unique_lock lock(observation_mutex);
            finished_while_held = observation.wait_for(lock, std::chrono::seconds(3), [] { return dial_finished; });
        }
        {
            std::lock_guard lock(observation_mutex);
            callback_enabled = false; release_callback = release_ready = release_expiry = true; observation.notify_all();
        }
        dialer.join();
        bool callback_settled = true;
        if (!ready_case) {
            std::unique_lock lock(observation_mutex);
            callback_settled = observation.wait_for(lock, std::chrono::seconds(2), [] { return callback_finished; });
        }
        require(observed && expiry_observed && finished_while_held && callback_settled && canceled == WGC_OK, "held callback/readiness released and all actors settled");
        require(readiness_published && held_before_control && !ready_guard_expired, "real connected callback published before control; caller held at connected entry without guard expiry");
        if (ready_case)
            std::printf("ready_callback_published=1 caller_held_before_control=1 guard_expired=0 cancellation=%u result=%d output=%u\n",
                        mode == "ready-cancel", result, stream != nullptr);
        require(success_control ? result == WGC_OK && stream && stream != untouched :
                result == (mode == "callback-timeout" ? WGC_TIMEOUT : WGC_CANCELED) && !stream,
                "held connected result matches cancellation; uncanceled success control owns output");
        // Diagnostic negative control: unwind with a real returned stream.
        // The driver requires this assertion and a clean LeakSanitizer exit.
        require(mode != "ready-success-reject", "intentional ready-success assertion; owned output released during unwind");
        wgc_stream_release(stream); stream = nullptr;
        if (mode != "callback-timeout" && !success_control) {
            wgc_release(handle.value); handle.value = nullptr;
            require(wgc_open(&fixture.values.config, &handle.value) == WGC_OK, "new tunnel after cancellation");
            expected_sockets = 2;
        }
        // More than the fixed 32-slot capacity, then a real successful dial:
        // stale errors/callbacks must not retain slots or complete a new flow.
        remote.port = 8080;
        for (int attempt = 0; attempt < 33; ++attempt)
            require(wgc_dial(handle.value, &remote, 6000000000, &stream) == WGC_RESET && !stream, "failed-dial slot recovery");
        remote.port = 8079;
        require(wgc_dial(handle.value, &remote, 6000000000, &stream) == WGC_OK && stream, "success after late callback and slot recovery");
        wgc_stream_release(stream); stream = nullptr;
    } else if (mode == "settle" || mode == "notify") {
        { std::lock_guard lock(observation_mutex); leave_waiting = release_leave = close_waiting = false; }
        { std::lock_guard lock(observation_mutex); notify_waiting = release_notify = false; }
        std::atomic<bool> closed{};
        std::thread dialer([&] {
            hold_leave = mode == "settle"; hold_notification = mode == "notify";
            result = wgc_dial(handle.value, &remote, 6000000000, &stream);
            hold_leave = hold_notification = false;
        });
        bool observed_leave;
        { std::unique_lock lock(observation_mutex); observed_leave = observation.wait_for(lock, std::chrono::seconds(2), [&] { return mode == "notify" ? notify_waiting : leave_waiting; }); }
        wgc_error close_result{};
        std::thread closer([&] {
            observe_close_wait = true; close_result = wgc_close(handle.value); closed = true;
        });
        bool observed_close;
        { std::unique_lock lock(observation_mutex); observed_close = observation.wait_for(lock, std::chrono::seconds(2), [] { return close_waiting; }); }
        const bool returned_early = closed.load();
        { std::lock_guard lock(observation_mutex); release_leave = release_notify = true; observation.notify_all(); }
        dialer.join(); closer.join();
        require(observed_leave && observed_close && !returned_early, "close observed waiting for admitted result publication");
        require(result == WGC_OK && stream && close_result == WGC_OK, "held completion released and settled");
        wgc_stream_release(stream);
    } else if (mode == "signal") {
        require(wgc_dial(handle.value, &remote, 6000000000, &stream) == WGC_OK && stream, "signal case dial");
        { std::lock_guard lock(observation_mutex); read_waiting = false; }
        size_t count = 55; unsigned char byte = 0xa5;
        std::thread reader([&] {
            observe_read_wait = true;
            result = wgc_read(stream, &byte, 1, &count, 6000000000);
        });
        bool observed;
        { std::unique_lock lock(observation_mutex); observed = observation.wait_for(lock, std::chrono::seconds(2), [] { return read_waiting; }); }
        signal_fault = 3; signal_failures = 0;
        const auto start = std::chrono::steady_clock::now();
        faulting_signals = true;
        const auto canceled = wgc_stream_cancel(stream);
        faulting_signals = false;
        reader.join();
        const auto elapsed = std::chrono::steady_clock::now() - start;
        signal_fault = 0;
        require(observed && canceled == WGC_OK && signal_failures == 3, "all three stream notifications faulted after actual read wait");
        require(result == WGC_CANCELED && count == 0 && byte == 0xa5 && elapsed < std::chrono::seconds(1), "independent cancellation wake settled reader");
        wgc_stream_release(stream);
    } else if (mode == "retained" || mode == "release") {
        require(wgc_dial(handle.value, &remote, 6000000000, &stream) == WGC_OK && stream, "dial retained stream");
        if (mode == "retained") require(wgc_close(handle.value) == WGC_OK, "close with retained stream");
        wgc_release(handle.value); handle.value = nullptr;
        size_t count = 55; unsigned char byte = 0xa5;
        require(wgc_read(stream, &byte, 1, &count, 0) == WGC_CLOSED && count == 0 && byte == 0xa5, "retained state after parent release");
        Handle next;
        require(wgc_open(&fixture.values.config, &next.value) == WGC_OK, "parent release freed process slot with retained stream");
        require(wgc_close(next.value) == WGC_OK, "new generation close"); expected_sockets = 2;
        wgc_stream_release(stream);
    } else throw std::runtime_error("unknown case");
    require(sockets == expected_sockets && connects == expected_sockets && tcp_attempts == 0, "dials never create host TCP or another UDP tuple");
    require(wgc_close(handle.value) == (handle.value ? WGC_OK : WGC_INVALID), "final close");
    fixture.finish();
    std::printf("case=%.*s host_tcp=0 udp_sockets=%u udp_connects=%u\n", static_cast<int>(mode.size()), mode.data(), expected_sockets, expected_sockets);
}
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    if ((type & 15) == SOCK_STREAM) { ++tcp_attempts; return -1; }
    ++sockets; return __real_socket(family, type, protocol);
}
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr* address, socklen_t length) {
    ++connects; return __real_connect(fd, address, length);
}
extern "C" err_t __real_wgc_private_tcp_connect(tcp_pcb*, const ip_addr_t*, u16_t, tcp_connected_fn);
extern "C" err_t __wrap_wgc_private_tcp_connect(tcp_pcb* pcb, const ip_addr_t* ip, u16_t port, tcp_connected_fn callback) {
    auto selected = callback;
    {
        std::lock_guard lock(observation_mutex);
        if (callback_enabled) { original_connected = callback; selected = connected_gate; }
    }
    const auto result = __real_wgc_private_tcp_connect(pcb, ip, port, selected);
    if (hold_connect.exchange(false)) hold_limit();
    { std::lock_guard lock(observation_mutex); connecting = true; observation.notify_all(); }
    return result;
}
extern "C" void __real__ZN3wgc6Tunnel8end_callEv(wgc::Tunnel*);
extern "C" wgc::Status __real__ZN3wgc8platform5Mutex4lockEv(wgc::platform::Mutex*);
extern "C" wgc::Status __wrap__ZN3wgc8platform5Mutex4lockEv(wgc::platform::Mutex* mutex) {
    const auto result = __real__ZN3wgc8platform5Mutex4lockEv(mutex);
    if (hold_control && result == wgc::Status::ok) { hold_control = false; hold_limit(); }
    return result;
}
extern "C" void __wrap__ZN3wgc6Tunnel8end_callEv(wgc::Tunnel* self) {
    if (hold_leave) {
        std::unique_lock lock(observation_mutex); leave_waiting = true; observation.notify_all();
        (void)observation.wait_for(lock, std::chrono::seconds(5), [] { return release_leave; });
    }
    inside_end_call = true;
    __real__ZN3wgc6Tunnel8end_callEv(self);
    inside_end_call = false;
}
extern "C" wgc::Status __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(
    wgc::platform::Event*, wgc::Deadline, const wgc::platform::Cancellation&);
extern "C" wgc::Status __wrap__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(
    wgc::platform::Event* self, wgc::Deadline until, const wgc::platform::Cancellation& token) {
    if (observe_limit_retry) {
        std::lock_guard lock(observation_mutex); limit_retry_waiting = true;
        if (!reported_limit_retry) { reported_limit_retry = true; ++limit_retry_count; }
        observation.notify_all();
    }
    if (observe_close_wait && after_cancel) {
        std::lock_guard lock(observation_mutex); close_waiting = true; observation.notify_all();
    }
    if (observe_read_wait) {
        std::lock_guard lock(observation_mutex); read_waiting = true; observation.notify_all();
    }
    const auto result = __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(self, until, token);
    if (hold_expiry && result == wgc::Status::timed_out && std::chrono::steady_clock::now() >= expiry_not_before) {
        std::unique_lock lock(observation_mutex); expiry_waiting = true; observation.notify_all();
        (void)observation.wait_for(lock, std::chrono::seconds(5), [] { return release_expiry; });
    }
    return result;
}
extern "C" wgc::Status __real__ZN3wgc6Stream9connectedENS_8DeadlineE(wgc::Stream*, wgc::Deadline);
extern "C" wgc::Status __wrap__ZN3wgc6Stream9connectedENS_8DeadlineE(wgc::Stream* self, wgc::Deadline until) {
    if (hold_ready) {
        hold_ready = false;
        std::unique_lock lock(observation_mutex);
        // Gate before the first state load, independently of Event::wait's
        // success/timeout fast paths. The actual owner callback runs normally.
        if (observation.wait_for(lock, std::chrono::seconds(3), [] { return callback_finished; })) {
            ready_waiting = true; observation.notify_all();
            if (!observation.wait_for(lock, std::chrono::seconds(5), [] { return release_ready; })) ready_guard_expired = true;
        } else { ready_guard_expired = true; observation.notify_all(); }
    }
    return __real__ZN3wgc6Stream9connectedENS_8DeadlineE(self, until);
}
extern "C" void __real__ZN3wgc5Owner14cancel_streamsEv(wgc::Owner*);
extern "C" void __wrap__ZN3wgc5Owner14cancel_streamsEv(wgc::Owner* self) {
    __real__ZN3wgc5Owner14cancel_streamsEv(self); after_cancel = true;
}
extern "C" wgc::Status __real__ZN3wgc8platform5Event6signalEv(wgc::platform::Event*);
extern "C" wgc::Status __wrap__ZN3wgc8platform5Event6signalEv(wgc::platform::Event* self) {
    if (inside_end_call && hold_notification) {
        std::unique_lock lock(observation_mutex); notify_waiting = true; observation.notify_all();
        (void)observation.wait_for(lock, std::chrono::seconds(5), [] { return release_notify; });
    }
    auto remaining = signal_fault.load();
    if (faulting_signals && remaining > 0 && signal_fault.compare_exchange_strong(remaining, remaining - 1)) {
        ++signal_failures; return wgc::Status::system_error;
    }
    return __real__ZN3wgc8platform5Event6signalEv(self);
}
int main(int argc, char** argv) {
    try {
        require(argc == 2, "case argument");
        require(socket(AF_INET, SOCK_STREAM, 0) == -1 && tcp_attempts == 1, "positive host TCP interception control");
        run(argv[1]); return 0;
    }
    catch (const std::exception& error) { std::fprintf(stderr, "%s\n", error.what()); return 1; }
}
