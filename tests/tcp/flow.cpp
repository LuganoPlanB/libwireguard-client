// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/api_handles.hpp"
#include "internal/runtime.hpp"
#include "echo_peer.h"
#include "../api/config_fixture.h"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/tcp.h"
#include "lwip/ip4.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/mem.h"
}
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <exception>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string_view>
#include <thread>
#include <vector>
#include <poll.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

namespace {
using namespace std::chrono_literals;
const pid_t client_process = getpid();
void require(bool okay, const char* message) { if (!okay) throw std::runtime_error(message); }
std::mutex observation;
std::condition_variable changed;
std::atomic<bool> pressure{}, tiny_socket{};
std::atomic<bool> output_pressure{};
std::atomic<std::size_t> output_rejected{};
std::atomic<std::size_t> attempts{}, rejected{}, credited{}, received{}, refused{}, retried{}, freed{}, sockets{}, connections{};
std::atomic<std::size_t> tcp_attempts{};
std::atomic<std::size_t> input_alloc_failures{};
std::atomic<bool> exhaust_on_receive{};
std::atomic<unsigned> heap_exhaustions{}, heap_ram_refusals{}, heap_pool_accepts{}, heap_input_progress{};
std::array<void*, 1024> heap_blocks{};
std::size_t heap_block_count{}; // actor only, published by heap_input_progress
void release_heap() {
    while (heap_block_count) mem_free(heap_blocks[--heap_block_count]);
}
std::atomic<pbuf*> refused_packet{};
std::atomic<tcp_recv_fn> receive_callback{};
std::atomic<tcp_poll_fn> poll_callback{};
std::atomic<tcp_pcb*> first_pcb{};
std::mutex trace_mutex;
struct Trace { unsigned send_buffer{}, send_window{}, receive_window{}, announced_window{}, unsent{}, unacked{}, persist{}, rtime{}, rto{}, retransmits{}, output_calls{}; int error{}; } trace;
void trace_pcb(tcp_pcb* pcb, int error) {
    if (pcb != first_pcb.load()) return;
    std::lock_guard lock(trace_mutex);
    trace.send_buffer = pcb->snd_buf; trace.send_window = pcb->snd_wnd; trace.receive_window = pcb->rcv_wnd; trace.announced_window = pcb->rcv_ann_wnd;
    trace.unsent = trace.unacked = 0;
    for (auto* seg = pcb->unsent; seg; seg = seg->next) trace.unsent += seg->len;
    for (auto* seg = pcb->unacked; seg; seg = seg->next) trace.unacked += seg->len;
    trace.persist = pcb->persist_backoff; trace.rtime = static_cast<unsigned>(pcb->rtime); trace.rto = pcb->rto;
    trace.retransmits = pcb->nrtx;
    trace.error = error; ++trace.output_calls;
}
std::atomic<int> tiny_send{}, tiny_receive{};
bool writer_waiting{}, reader_held{}, release_reader{}, expiry_held{}, release_expiry{};
bool input_waiting{}, release_input{};
std::atomic<bool> hold_input{};
std::atomic<bool> hold_fin_input{}, expire_timewait{}, native_close_pending{};
std::atomic<unsigned> close_attempts{}, close_refusals{}, close_native{}, fin_callbacks{}, orderly_frees{}, last_ack{}, time_wait{}, expired_time_wait{}, detached_time_wait{};
std::atomic<bool> released_before_input{};
std::atomic<unsigned> late_receive{}, safe_aborts{};
std::atomic<bool> tail_lock_held{};
std::atomic<unsigned> closing_owned{};
bool owner_waiting{}, release_owner{}, write_held{}, release_write{}, write_finished{};
std::atomic<bool> hold_owner_wait{}, hold_tcp_write{};
std::atomic<std::size_t> owner_ready_bytes{}, owner_submitted{};
thread_local bool observe_writer{}, hold_reader{}, hold_expiry{};
thread_local bool observe_read_wait{};
std::atomic<unsigned> read_waits{};
thread_local unsigned reader_locks{};
void notify() { std::lock_guard lock(observation); changed.notify_all(); }
template<class Predicate> bool wait(Predicate predicate, std::chrono::milliseconds duration = 3000ms) {
    std::unique_lock lock(observation); return changed.wait_for(lock, duration, predicate);
}
struct Fixture {
    test_identity client{}, server{};
    config_fixture values{};
    pid_t child{-1}; int stop{-1};
    explicit Fixture(int flags) {
        try {
            require(test_identity_generate(&client) == 0 && test_identity_generate(&server) == 0, "ephemeral identities");
            config_fixture_init(&values); values.config.resolver = nullptr;
            std::memcpy(values.private_key, client.private_key, 32); std::memcpy(values.peer_key, server.public_key, 32);
            int ready[2], stopping[2]; require(pipe(ready) == 0 && pipe(stopping) == 0, "peer pipes");
            child = fork(); require(child >= 0, "peer process");
            if (!child) {
                close(ready[0]); close(stopping[1]);
                const int code = echo_peer_run(&server, client.public_key, ready[1], stopping[0], flags);
                test_identity_wipe(&client, sizeof(client)); test_identity_wipe(&server, sizeof(server));
                test_identity_wipe(&values, sizeof(values)); _exit(code);
            }
            close(ready[1]); close(stopping[0]); stop = stopping[1];
            pollfd observed{ready[0], POLLIN, 0}; std::uint16_t port{};
            const auto count = poll(&observed, 1, 5000) > 0 ? read(ready[0], &port, sizeof(port)) : -1;
            close(ready[0]); require(count == sizeof(port) && port, "peer ready deadline"); values.config.peer.port = port;
            sockets = connections = tcp_attempts = 0;
        } catch (...) { cleanup(); throw; }
    }
    void cleanup() noexcept {
        if (stop >= 0) { close(stop); stop = -1; }
        if (child > 0) { int status{}; (void)waitpid(child, &status, 0); child = -1; }
        test_identity_wipe(&client, sizeof(client)); test_identity_wipe(&server, sizeof(server)); test_identity_wipe(&values, sizeof(values));
    }
    ~Fixture() { cleanup(); }
    void finish() {
        close(stop); stop = -1; int status{}; const auto pid = child; child = -1;
        require(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0, "peer settled and window precondition executed");
    }
};
struct Tunnel { wgc_tunnel* value{}; ~Tunnel() { wgc_release(value); } };
struct Streams {
    std::vector<wgc_stream*> values;
    ~Streams() { for (auto* stream : values) wgc_stream_release(stream); }
    wgc_stream* dial(wgc_tunnel* tunnel) {
        const wgc_endpoint endpoint{{WGC_IPV4, {10,77,0,1}}, 8079, 0}; wgc_stream* result{};
        require(wgc_dial(tunnel, &endpoint, 8000000000, &result) == WGC_OK && result, "flow dial");
        values.push_back(result); return result;
    }
};
struct Workers {
    wgc_tunnel* tunnel;
    std::vector<std::thread> threads;
    std::mutex mutex;
    std::exception_ptr error;
    explicit Workers(wgc_tunnel* value) : tunnel(value) {}
    template<class Function> void start(Function function) {
        threads.emplace_back([this, function] {
            try { function(); }
            catch (...) {
                { std::lock_guard lock(mutex); if (!error) error = std::current_exception(); }
                (void)wgc_cancel(tunnel);
            }
        });
    }
    void join() {
        for (auto& thread : threads) if (thread.joinable()) thread.join();
        if (error) std::rethrow_exception(error);
    }
    ~Workers() {
        for (const auto& thread : threads) if (thread.joinable()) { (void)wgc_cancel(tunnel); break; }
        for (auto& thread : threads) if (thread.joinable()) thread.join();
    }
};
struct Release {
    ~Release() {
        pressure = false;
        output_pressure = false;
        owner_ready_bytes = 0;
        std::lock_guard lock(observation); release_reader = release_expiry = release_input = release_owner = release_write = true; changed.notify_all();
    }
};
std::vector<std::byte> pattern(std::size_t size, unsigned seed) {
    std::vector<std::byte> bytes(size);
    for (std::size_t i = 0; i < size; ++i) bytes[i] = std::byte((i * 73 + i / 17 + seed * 31) & 255);
    return bytes;
}
void write_all(wgc_stream* stream, const std::vector<std::byte>& bytes, std::uint64_t timeout = 10000000000) {
    std::size_t offset{};
    while (offset < bytes.size()) {
        const auto size = std::min<std::size_t>(10373, bytes.size() - offset); std::size_t count{};
        const auto code = wgc_write(stream, bytes.data() + offset, size, &count, timeout);
        if (code != WGC_OK) {
            const auto stats = stream->stream->stats();
            std::fprintf(stderr, "write_error=%d offset=%zu count=%zu queued=%zu rx=%zu accepted=%llu submitted=%llu consumed=%llu refused=%llu\n", code, offset, count, stats.write_queued, stats.receive_queued,
                static_cast<unsigned long long>(stats.accepted), static_cast<unsigned long long>(stats.submitted), static_cast<unsigned long long>(stats.consumed), static_cast<unsigned long long>(stats.refused));
            std::fprintf(stderr, "received=%llu credited=%llu write_pressure=%llu\n", static_cast<unsigned long long>(stats.received), static_cast<unsigned long long>(stats.credited), static_cast<unsigned long long>(stats.write_pressure));
            std::lock_guard lock(trace_mutex);
            std::fprintf(stderr, "client_sendbuf=%u send_window=%u receive_window=%u announced=%u unsent=%u unacked=%u persist=%u rtime=%u rto=%u nrtx=%u trace_calls=%u output_error=%d\n", trace.send_buffer, trace.send_window, trace.receive_window, trace.announced_window, trace.unsent, trace.unacked, trace.persist, trace.rtime, trace.rto, trace.retransmits, trace.output_calls, trace.error);
        }
        require(code == WGC_OK && count > 0 && count <= size && count <= wgc::stream_write_capacity, "positive exact partial write");
        offset += count;
    }
}
void read_all(wgc_stream* stream, const std::vector<std::byte>& expected, bool slow = false) {
    std::array<std::byte, 1537> bytes; std::size_t offset{};
    while (offset < expected.size()) {
        const auto size = std::min({bytes.size(), expected.size() - offset, slow ? std::size_t{257} : bytes.size()});
        std::size_t count{}; const auto code = wgc_read(stream, bytes.data(), size, &count, slow ? 30000000000 : 12000000000);
        if (code != WGC_OK) {
            const auto stats = stream->stream->stats();
            std::fprintf(stderr, "read_error=%d offset=%zu count=%zu accepted=%llu submitted=%llu received=%llu consumed=%llu credited=%llu refused=%llu pressure=%llu\n", code, offset, count,
                static_cast<unsigned long long>(stats.accepted), static_cast<unsigned long long>(stats.submitted), static_cast<unsigned long long>(stats.received), static_cast<unsigned long long>(stats.consumed), static_cast<unsigned long long>(stats.credited), static_cast<unsigned long long>(stats.refused), static_cast<unsigned long long>(stats.write_pressure));
            std::lock_guard lock(trace_mutex);
            std::fprintf(stderr, "first_client_sendbuf=%u send_window=%u receive_window=%u unsent=%u unacked=%u rtime=%u rto=%u nrtx=%u rx_alloc_failures=%zu\n", trace.send_buffer, trace.send_window, trace.receive_window, trace.unsent, trace.unacked, trace.rtime, trace.rto, trace.retransmits, input_alloc_failures.load());
        }
        require(code == WGC_OK && count > 0 && count <= size, "positive bounded read");
        require(std::equal(bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(count), expected.begin() + static_cast<std::ptrdiff_t>(offset)), "stream ordering/exact bytes");
        offset += count; if (slow) std::this_thread::sleep_for(1ms);
    }
}
void settled(wgc_stream* stream, std::size_t size) {
    // The final consumed prefix wakes owner; observe its credit independently.
    const auto end = std::chrono::steady_clock::now() + 3s;
    wgc::StreamStats stats;
    do { stats = stream->stream->stats(); if (stats.credited == size) break; std::this_thread::sleep_for(1ms); }
    while (std::chrono::steady_clock::now() < end);
    require(stats.accepted == size && stats.submitted == size && stats.received == size && stats.consumed == size && stats.credited == size, "all accepted/submitted/received/consumed/credited bytes accounted");
    require(stats.write_queued == 0 && stats.receive_queued == 0 && stats.write_peak <= wgc::stream_write_capacity && stats.receive_peak <= wgc::stream_receive_capacity, "bounded drained queues");
}
wgc_error zero_ready(wgc_stream* stream, const std::vector<std::byte>& bytes, std::size_t& count) {
    // Queue space is ready, but owner may briefly own its mutex. Each zero call
    // makes one nonwaiting observation; the test retries only zero transfers.
    const auto end = std::chrono::steady_clock::now() + 1s;
    wgc_error result;
    do {
        count = 99; result = wgc_write(stream, bytes.data(), bytes.size(), &count, 0);
        if (result != WGC_OK) { require(result == WGC_TIMEOUT && count == 0, "zero-time contention transfers nothing"); std::this_thread::sleep_for(1ms); }
    } while (result != WGC_OK && std::chrono::steady_clock::now() < end);
    return result;
}
void transfer_case(wgc_tunnel* tunnel, std::string_view mode) {
    Streams flows; flows.values.resize(2);
    std::mutex start_mutex; std::condition_variable start_changed; unsigned ready{}; bool go{};
    const wgc_endpoint endpoint{{WGC_IPV4, {10,77,0,1}}, 8079, 0};
    Workers dialers(tunnel);
    struct StartRelease { std::mutex& mutex; std::condition_variable& changed; bool& go;
        ~StartRelease() { std::lock_guard lock(mutex); go = true; changed.notify_all(); }
    } start_release{start_mutex, start_changed, go};
    for (unsigned i = 0; i < 2; ++i) dialers.start([&, i] {
        {
            std::unique_lock lock(start_mutex); ++ready; start_changed.notify_all();
            require(start_changed.wait_for(lock, 3s, [&] { return go; }), "concurrent dial start gate");
        }
        require(wgc_dial(tunnel, &endpoint, 8000000000, &flows.values[i]) == WGC_OK && flows.values[i], "simultaneous numeric dial");
    });
    {
        std::unique_lock lock(start_mutex);
        require(start_changed.wait_for(lock, 3s, [&] { return ready == 2; }), "both numeric dials ready");
        go = true; start_changed.notify_all();
    }
    dialers.join(); auto* first = flows.values[0]; auto* second = flows.values[1];
    auto a = pattern(mode == "tiny" ? 65536 : 2 * 1024 * 1024, 1);
    auto b = pattern(a.size(), 2);
    Workers workers(tunnel); Release release;
    workers.start([&] { write_all(first, a); }); workers.start([&] { read_all(first, a); });
    workers.start([&] { write_all(second, b); }); workers.start([&] { read_all(second, b); });
    workers.join(); settled(first, a.size()); settled(second, b.size());
    std::printf("refused_pbufs=%llu/%llu\n", static_cast<unsigned long long>(first->stream->stats().refused), static_cast<unsigned long long>(second->stream->stats().refused));
    if (mode == "tiny") require(tiny_send > 0 && tiny_send <= 32768 && tiny_receive > 0 && tiny_receive <= 32768, "actual tiny Linux UDP buffers");
    std::printf("simultaneous_numeric_dials=2 peer_synack_pair=1 streams=2 bytes_each=%zu duplex_matched=1 queued_caps=%zu/%zu linux_buffers=%d/%d\n", a.size(), wgc::stream_receive_capacity, wgc::stream_write_capacity, tiny_send.load(), tiny_receive.load());
}
void slow_case(wgc_tunnel* tunnel) {
    Streams flows; auto* slow = flows.dial(tunnel); auto* fast = flows.dial(tunnel);
    auto a = pattern(1024 * 1024, 3); auto b = pattern(64 * 1024, 4);
    Workers workers(tunnel); Release release;
    // A deliberately zero-window flow may have backed off through 3/6/12s
    // retransmission intervals before its reader resumes. Keep a finite budget
    // covering that protocol state; the independent probe still has an 8s bound.
    workers.start([&] { write_all(slow, a, 30000000000); });
    auto stalled = [&] {
        const auto stats = slow->stream->stats();
        std::lock_guard lock(trace_mutex);
        return stats.receive_queued == TCP_WND && stats.write_queued == wgc::stream_write_capacity &&
            stats.consumed == 0 && stats.credited == 0 && trace.receive_window == 0 && trace.announced_window == 0;
    };
    const auto stall_end = std::chrono::steady_clock::now() + 5s;
    while (!stalled() && std::chrono::steady_clock::now() < stall_end) std::this_thread::sleep_for(1ms);
    require(stalled(), "actual full TCP receive window, full write queue and zero application credit");
    std::atomic<bool> probe_done{}; std::atomic<unsigned> samples{}; std::atomic<bool> valid{true};
    const auto start = std::chrono::steady_clock::now();
    Workers foreground(tunnel); foreground.start([&] { write_all(fast, b); }); foreground.start([&] { read_all(fast, b); probe_done = true; });
    foreground.start([&] {
        const auto end = std::chrono::steady_clock::now() + 10s;
        do {
            const auto stats = slow->stream->stats();
            { std::lock_guard lock(trace_mutex); if (trace.receive_window != 0 || stats.receive_queued != TCP_WND || stats.consumed || stats.credited) valid = false; }
            ++samples; std::this_thread::sleep_for(2ms);
        } while (!probe_done.load() && std::chrono::steady_clock::now() < end);
    });
    foreground.join();
    require(std::chrono::steady_clock::now() - start < 8s, "blocked reader did not monopolize owner");
    require(valid && samples > 1 && stalled(), "zero receive window and no credit held throughout independent probe");
    workers.start([&] { read_all(slow, a, true); }); workers.join(); settled(slow, a.size()); settled(fast, b.size());
    std::printf("blocked_reader_fairness=1 tcp_window=%u receive_credit=0 during_probe_samples=%u slow_bytes=1048576 independent_bytes=65536 all_bytes_accounted=1\n", static_cast<unsigned>(TCP_WND), samples.load());
}
void pressure_case(wgc_tunnel* tunnel, std::string_view mode) {
    Streams flows; auto* stream = flows.dial(tunnel);
    auto bytes = pattern(wgc::stream_write_capacity, 5); const auto original = bytes;
    auto extra = pattern(733, 6);
    Workers workers(tunnel); Release release;
    pressure = true; rejected = attempts = 0;
    std::size_t count = 99;
    const auto ready = zero_ready(stream, bytes, count);
    require(ready == WGC_OK && count == bytes.size(), "zero-time ready write copies prefix without owner wait");
    std::fill(bytes.begin(), bytes.end(), std::byte{0xee});
    require(wait([] { return rejected.load() > 0; }), "actual tcp_write ERR_MEM injection");
    const auto before = attempts.load(); std::this_thread::sleep_for(100ms);
    require(attempts.load() <= before + 1, "ERR_MEM waits for sent/poll; no busy loop");
    count = 99;
    require(wgc_write(stream, extra.data(), extra.size(), &count, 0) == WGC_TIMEOUT && count == 0, "zero-time full queue checks once without transfer");
    if (mode == "pressure") {
        count = 99;
        require(wgc_write(stream, extra.data(), extra.size(), &count, 50000000) == WGC_TIMEOUT && count == 0, "timed full queue cannot leave a later write request");
        pressure = false; read_all(stream, original); settled(stream, original.size());
        std::byte byte{0xa5}; count = 99;
        require(wgc_read(stream, &byte, 1, &count, 100000000) == WGC_TIMEOUT && count == 0 && byte == std::byte{0xa5}, "timed-out bytes never appeared later");
    } else {
        wgc_error result{}; std::size_t accepted = 99;
        { std::lock_guard lock(observation); writer_waiting = expiry_held = release_expiry = false; }
        workers.start([&] {
            observe_writer = true; hold_expiry = mode == "timed-ready";
            result = wgc_write(stream, extra.data(), extra.size(), &accepted, mode == "timed-ready" ? 50000000 : 10000000000);
        });
        require(wait([] { return writer_waiting; }), "write actually waiting on full queue");
        count = 99;
        require(wgc_write(stream, extra.data(), extra.size(), &count, 0) == WGC_BUSY && count == 0, "second writer is busy and transfers nothing");
        require(wgc_shutdown_write(stream, 0) == WGC_BUSY, "half-close shares write-direction admission");
        if (mode == "timed-ready") {
            require(wait([] { return expiry_held; }), "expired native write wait held before observation");
            { std::lock_guard lock(observation); owner_waiting = release_owner = false; }
            owner_submitted = 0;
            owner_ready_bytes = original.size();
            hold_owner_wait = true;
            pressure = false;
            require(wait([&] { return attempts.load() > before; }, 2500ms), "poll callback retried after memory pressure");
            require(wait([] { return owner_waiting; }), "owner held outside queue mutex after submission");
            require(owner_submitted.load() == original.size() && stream->stream->stats().write_queued == 0,
                    "expired writer observes actual queue space with owner quiescent");
            { std::lock_guard lock(observation); release_expiry = true; changed.notify_all(); }
            workers.join(); require(result == WGC_OK && accepted == extra.size(), "readiness wins expired wait with exact owned prefix");
            owner_ready_bytes = 0;
            { std::lock_guard lock(observation); release_owner = true; changed.notify_all(); }
            auto expected = original; expected.insert(expected.end(), extra.begin(), extra.end());
            read_all(stream, expected); settled(stream, expected.size());
        } else {
            require(wgc_stream_cancel(stream) == WGC_OK, "cancel full write"); workers.join();
            require(result == WGC_CANCELED && accepted == 0, "cancel wins over full queue without partial count");
        }
    }
    std::printf("pressure_attempts=%zu refused=%zu copied_caller_storage=1 exact_partial_counts=1\n", attempts.load(), rejected.load());
}
void output_case(wgc_tunnel* tunnel) {
    Streams flows; auto* stream = flows.dial(tunnel); auto bytes = pattern(wgc::stream_write_capacity, 10);
    Release release; received = output_rejected = 0; output_pressure = true;
    write_all(stream, bytes);
    require(wait([] { return output_rejected.load() > 0; }), "actual tcp_output ERR_MEM after stack accepted queued bytes");
    const auto stats = stream->stream->stats();
    require(stats.accepted == bytes.size() && stats.submitted == bytes.size() && stats.write_queued == 0 && received == 0, "accepted unsent bytes remain in lwIP after output pressure");
    output_pressure = false;
    require(wait([&] { return received.load() == bytes.size(); }, 2500ms), "poll/sent retries tcp_output even without another caller write");
    read_all(stream, bytes); settled(stream, bytes.size());
    std::puts("accepted_unsent_pressure=1 callback_output_retry=1 no_new_write=1 bytes=4096");
}
void refusal_case(wgc_tunnel* tunnel) {
    Streams flows; auto* stream = flows.dial(tunnel); auto bytes = pattern(128, 7);
    Workers workers(tunnel); Release release;
    credited = refused = retried = freed = 0; refused_packet = nullptr;
    { std::lock_guard lock(observation); reader_held = release_reader = input_waiting = release_input = false; }
    hold_input = true;
    write_all(stream, bytes);
    require(wait([] { return input_waiting; }), "actual echo payload held before stack input");
    workers.start([&] { hold_reader = true; reader_locks = 0; read_all(stream, bytes); });
    require(wait([] { return reader_held; }), "reader held while owning actual stream mutex");
    { std::lock_guard lock(observation); release_input = true; changed.notify_all(); }
    require(wait([] { return refused.load() > 0; }), "actual raw receive refused pbuf");
    require(credited == 0 && freed == 0, "refused pbuf retained and unconsumed bytes uncredited");
    { std::lock_guard lock(observation); release_reader = true; changed.notify_all(); }
    workers.join(); settled(stream, bytes.size());
    require(retried > 0 && freed == 1 && credited == bytes.size(), "same pbuf retried, freed once, exact consumed credit");
    std::puts("refusal_precondition=1 same_pbuf_retried=1 freed_once=1 consumed_credit=128 held_actors=0");
}
void lock_case(wgc_tunnel* tunnel, bool control) {
    Streams flows; auto* stream = flows.dial(tunnel); auto bytes = pattern(wgc::stream_write_capacity, 9);
    wgc_error result{}; std::size_t read_count = 99; std::byte byte{0xa5};
    Workers workers(tunnel); Release release;
    { std::lock_guard lock(observation); reader_held = release_reader = false; }
    workers.start([&] {
        hold_reader = true; reader_locks = 0;
        if (control) {
            wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
            result = wgc_status(tunnel, &status);
        } else result = wgc_read(stream, &byte, 1, &read_count, 10000000000);
    });
    require(wait([] { return reader_held; }), "actual control/stream mutex hold observed");
    std::size_t count = 99;
    const auto start = std::chrono::steady_clock::now();
    const auto code = control ? zero_ready(stream, bytes, count) : wgc_write(stream, bytes.data(), bytes.size(), &count, 0);
    require(std::chrono::steady_clock::now() - start < 1s, "zero-time write does not wait behind held internal mutex");
    if (control) require(code == WGC_OK && count == bytes.size(), "zero ready write admitted while status control mutex held");
    else {
        require(code == WGC_TIMEOUT && count == 0, "zero write with unavailable queue mutex transfers nothing");
        const auto timed = std::chrono::steady_clock::now(); count = 99;
        require(wgc_write(stream, bytes.data(), bytes.size(), &count, 50000000) == WGC_TIMEOUT && count == 0, "queue mutex wait obeys original deadline");
        require(std::chrono::steady_clock::now() - timed >= 50ms && std::chrono::steady_clock::now() - timed < 1s, "bounded original mutex deadline");
        require(wgc_stream_cancel(stream) == WGC_OK, "cancel signals without acquiring held stream mutex");
    }
    { std::lock_guard lock(observation); release_reader = true; changed.notify_all(); }
    workers.join();
    if (control) { require(result == WGC_OK, "status settled"); read_all(stream, bytes); settled(stream, bytes.size()); }
    else {
        require(result == WGC_CANCELED && read_count == 0 && byte == std::byte{0xa5}, "held read settled on cancellation without transfer");
        require(stream->stream->stats().accepted == 0, "zero/timed mutex failures retained no request");
    }
    std::puts(control ? "held_control_zero_ready=1 actors_settled=1" : "held_stream_zero_timeout=1 absolute_timeout=1 cancellation_wake=1 actors_settled=1");
}
void read_lock_case(wgc_tunnel* tunnel, std::string_view mode) {
    Streams flows; auto* stream = flows.dial(tunnel); auto bytes = pattern(128, 11);
    wgc_error writer_result{}, read_result{}; std::size_t written = 99, read_count = 99;
    std::byte output{0xa5}; bool read_done{};
    Workers workers(tunnel); Release release;
    {
        std::lock_guard lock(observation);
        reader_held = release_reader = expiry_held = release_expiry = write_held = release_write = write_finished = false;
    }
    const bool after_timeout = mode == "read-after-timeout";
    if (after_timeout) {
        workers.start([&] {
            hold_expiry = true;
            read_result = wgc_read(stream, &output, 1, &read_count, 50000000);
            { std::lock_guard lock(observation); read_done = true; changed.notify_all(); }
        });
        require(wait([] { return expiry_held; }), "actual expired read wait held before queue reinspection");
    }
    if (mode == "read-owner") {
        hold_tcp_write = true; write_all(stream, bytes);
        require(wait([] { return write_held; }), "owner held inside actual tcp_write with queue mutex owned");
    } else {
        workers.start([&] {
            hold_reader = true; reader_locks = 0;
            writer_result = wgc_write(stream, bytes.data(), bytes.size(), &written, 10000000000);
        });
        require(wait([] { return reader_held; }), "writer held while owning actual stream queue mutex");
    }
    bool returned_while_held = true;
    if (after_timeout) {
        { std::lock_guard lock(observation); release_expiry = true; changed.notify_all(); }
        returned_while_held = wait([&] { return read_done; }, 1000ms);
    } else {
        const auto start = std::chrono::steady_clock::now(); read_count = 99;
        require(wgc_read(stream, &output, 1, &read_count, 0) == WGC_TIMEOUT && read_count == 0 && output == std::byte{0xa5}, "zero read behind held queue transfers nothing");
        require(std::chrono::steady_clock::now() - start < 1s, "zero read never waits for held writer/owner");
        const auto timed = std::chrono::steady_clock::now(); read_count = 99;
        require(wgc_read(stream, &output, 1, &read_count, 50000000) == WGC_TIMEOUT && read_count == 0 && output == std::byte{0xa5}, "finite read obeys original deadline with untouched buffer");
        require(std::chrono::steady_clock::now() - timed >= 50ms && std::chrono::steady_clock::now() - timed < 1s, "held read mutex deadline bound");
    }
    require(wgc_stream_cancel(stream) == WGC_OK, "cancel while writer/owner holds queue mutex");
    if (!after_timeout) {
        read_count = 99;
        require(wgc_read(stream, &output, 1, &read_count, 0) == WGC_CANCELED && read_count == 0 && output == std::byte{0xa5}, "read cancellation precedes mutex/readiness/expiry");
    }
    { std::lock_guard lock(observation); release_reader = release_write = release_expiry = true; changed.notify_all(); }
    if (mode == "read-owner") require(wait([] { return write_finished; }), "held owner tcp_write released and settled");
    workers.join();
    require(returned_while_held, "expired read returned before mutex hold was released");
    if (after_timeout) require(read_result == WGC_TIMEOUT && read_count == 0 && output == std::byte{0xa5}, "post-timeout queue reinspection cannot block or transfer");
    if (mode != "read-owner") require(writer_result == WGC_CANCELED && written == 0, "held writer settled without transfer");
    std::printf("case=%.*s held_actors=0 zero_count=0 buffer_unchanged=1 deadline_safe=1\n", static_cast<int>(mode.size()), mode.data());
}
std::size_t descriptors() {
    std::size_t count{}; for (const auto& entry : std::filesystem::directory_iterator("/proc/self/fd")) { (void)entry; ++count; } return count;
}
void retired(wgc_stream* stream) {
    const auto end = std::chrono::steady_clock::now() + 3s;
    while (!stream->stream->stats().retired && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(1ms);
    require(stream->stream->stats().retired, "owner retired PCB and callback context");
}
void retained_case(wgc_tunnel* tunnel, bool reset) {
    Streams flows; Release release; auto bytes = pattern(128, 12);
    auto terminate = [&](wgc_stream* stream) {
        if (reset) {
            write_all(stream, bytes); std::byte byte{0xa5}; std::size_t count = 99;
            require(wgc_read(stream, &byte, 1, &count, 3000000000) == WGC_RESET && count == 0 && byte == std::byte{0xa5}, "retained reset handle");
        } else require(wgc_stream_cancel(stream) == WGC_OK, "retained canceled handle");
        retired(stream);
    };
    for (std::size_t i = 0; i < wgc::stream_limit; ++i) terminate(flows.dial(tunnel));
    const auto charged = descriptors();
    const wgc_endpoint endpoint{{WGC_IPV4, {10,77,0,1}}, 8079, 0};
    wgc_stream* rejected_handle{};
    for (unsigned i = 0; i < 64; ++i) {
        rejected_handle = reinterpret_cast<wgc_stream*>(1);
        require(wgc_dial(tunnel, &endpoint, 100000000, &rejected_handle) == WGC_RESOURCE && !rejected_handle, "retained terminal handles still charge aggregate quota");
    }
    require(descriptors() == charged, "retained retry attempts allocate no additional flow events");
    {
        std::lock_guard lock(observation); owner_waiting = release_owner = false;
    }
    hold_owner_wait = true;
    require(wgc_dial(tunnel, &endpoint, 100000000, &rejected_handle) == WGC_RESOURCE && !rejected_handle, "quota pressure wakes maintenance");
    require(wait([] { return owner_waiting; }), "owner held outside stack work and timers");
    wgc_stream_release(flows.values[0]); flows.values[0] = nullptr;
    for (unsigned i = 0; i < 64; ++i) {
        rejected_handle = reinterpret_cast<wgc_stream*>(1);
        require(wgc_dial(tunnel, &endpoint, 0, &rejected_handle) == WGC_TIMEOUT && !rejected_handle, "expired dial does not publish late work");
    }
    for (unsigned i = 0; i < 64; ++i)
        require(wgc_dial(tunnel, &endpoint, 10000000, &rejected_handle) == WGC_TIMEOUT && !rejected_handle, "released quota and unpublished finite failures reclaim without owner/timer progress");
    require(descriptors() == charged, "unpublished failure reuse keeps event/ring allocation count fixed");
    { std::lock_guard lock(observation); release_owner = true; changed.notify_all(); }
    terminate(flows.dial(tunnel));
    for (unsigned i = 1; i < 8; ++i) {
        wgc_stream_release(flows.values[i]); flows.values[i] = nullptr;
        terminate(flows.dial(tunnel));
    }
    require(descriptors() == charged, "replacement terminal contexts remain within fixed event quota");
    require(wgc_dial(tunnel, &endpoint, 100000000, &rejected_handle) == WGC_RESOURCE && !rejected_handle, "quota still enforced after lifetime success count exceeds 32");
    std::printf("retained_%s=32 rejected=65 unpublished_reused=64 lifetime_successes=40 live_storage_slots=32 fixed_events=1\n", reset ? "reset" : "cancel");
}
void aggregate_case(wgc_tunnel* tunnel, bool concurrent) {
    Streams flows;
    for (std::size_t i = 0; i < wgc::stream_limit; ++i) (void)flows.dial(tunnel);
    const wgc_endpoint remote{{WGC_IPV4, {10,77,0,1}}, 8079, 0}; wgc_stream* denied = reinterpret_cast<wgc_stream*>(1);
    require(wgc_dial(tunnel, &remote, 1000000000, &denied) == WGC_RESOURCE && !denied, "fixed aggregate stream limit");
    Release release; pressure = true; attempts = rejected = 0;
    std::vector<std::vector<std::byte>> expected;
    for (std::size_t i = 0; i < flows.values.size(); ++i) expected.push_back(pattern(wgc::stream_write_capacity, static_cast<unsigned>(8 + i)));
    for (std::size_t i = 0; i < flows.values.size(); ++i) {
        auto* stream = flows.values[i]; const auto& bytes = expected[i];
        std::size_t count{};
        require(wgc_write(stream, bytes.data(), bytes.size(), &count, 1000000000) == WGC_OK && count == bytes.size(), "bounded aggregate queued ownership");
    }
    require(wait([] { return rejected.load() >= wgc::stream_limit; }), "every stream hit real ERR_MEM");
    const auto pressured_by = std::chrono::steady_clock::now() + 3s;
    bool all_pressured = false;
    do {
        all_pressured = std::all_of(flows.values.begin(), flows.values.end(), [](auto* stream) { return stream->stream->stats().write_pressure != 0; });
        if (!all_pressured) std::this_thread::sleep_for(1ms);
    } while (!all_pressured && std::chrono::steady_clock::now() < pressured_by);
    require(all_pressured, "all32 distinct streams encounter real stack memory refusal before release");
    std::size_t write_sum{}, receive_sum{};
    for (auto* stream : flows.values) {
        const auto stats = stream->stream->stats(); write_sum += stats.write_queued; receive_sum += stats.receive_queued;
        require(stats.accepted == wgc::stream_write_capacity && stats.submitted == 0, "pressure preserves all owned bytes");
    }
    require(write_sum == wgc::stream_limit * wgc::stream_write_capacity && receive_sum == 0, "exact aggregate TX cap under pressure");
    const auto before = attempts.load(); std::this_thread::sleep_for(100ms);
    require(attempts.load() <= before + wgc::stream_limit, "aggregate pressure does not spin owner");
    pressure = false;
    auto verify = [&](std::size_t i) { read_all(flows.values[i], expected[i]); settled(flows.values[i], expected[i].size()); };
    if (concurrent) {
        Workers readers(tunnel);
        for (std::size_t i = 0; i < flows.values.size(); ++i) readers.start([&, i] { verify(i); });
        readers.join();
    } else for (std::size_t i = 0; i < flows.values.size(); ++i) verify(i);
    Workers quiet(tunnel);
    for (auto* stream : flows.values) quiet.start([stream] {
        std::byte untouched{0xa5}; std::size_t count = 99;
        require(wgc_read(stream, &untouched, 1, &count, 100000000) == WGC_TIMEOUT && !count && untouched == std::byte{0xa5}, "each aggregate stream has no duplicate trailing byte");
    });
    quiet.join();
    std::printf("streams=%zu queued_write_cap=%zu receive_cap=%zu accepted_delivered=%zu distinct_patterns=32 exact_bytes_each=4096 duplicate_bytes=0 concurrent_readers=%d rx_alloc_failures=%zu\n", wgc::stream_limit, write_sum, wgc::stream_limit * wgc::stream_receive_capacity, write_sum, concurrent ? 32 : 1, input_alloc_failures.load());
}
void receive_heap_case(wgc_tunnel* tunnel) {
    Streams flows; auto* stream = flows.dial(tunnel); auto bytes = pattern(4096, 21);
    exhaust_on_receive = true;
    write_all(stream, bytes); read_all(stream, bytes); settled(stream, bytes.size());
    require(wait([] { return heap_input_progress.load() != 0 || heap_exhaustions.load() != 0; }), "actual receive encountered controlled heap exhaustion");
    require(heap_exhaustions == 1 && heap_ram_refusals == 1 && heap_pool_accepts == 1 && heap_input_progress == 1, "RX pool accepts data while actual TX heap cannot allocate an ACK pbuf");
    std::byte untouched{0xa5}; std::size_t count = 99;
    require(wgc_read(stream, &untouched, 1, &count, 100000000) == WGC_TIMEOUT && !count && untouched == std::byte{0xa5}, "heap recovery returns exactly4096 bytes without duplication");
    std::printf("rx_heap_exhaustions=%u ram_control_refused=%u pool_accepted=%u input_progress=%u bytes=4096 exact=1\n", heap_exhaustions.load(), heap_ram_refusals.load(), heap_pool_accepts.load(), heap_input_progress.load());
}
void eof(wgc_stream* stream) {
    std::byte byte{0xa5}; std::size_t count = 99;
    require(wgc_read(stream, &byte, 1, &count, 3000000000) == WGC_CLOSED && count == 0 && byte == std::byte{0xa5}, "orderly EOF is zero and preserves caller storage");
}
void close_case(wgc_tunnel* tunnel, std::string_view mode) {
    Streams flows; auto* stream = flows.dial(tunnel); auto bytes = pattern(mode == "fin-lock" ? 128 : 1024, 17);
    Workers workers(tunnel); Release release;
    if (mode == "close-late") {
        hold_input = true; write_all(stream, bytes);
        require(wait([] { return input_waiting; }), "actual late payload held outside stack input");
        require(wgc_stream_cancel(stream) == WGC_OK, "cancel while owner input held");
        flows.values[0] = nullptr; wgc_stream_release(stream); released_before_input = true;
        { std::lock_guard lock(observation); release_input = true; changed.notify_all(); }
        require(wait([] { return late_receive.load() != 0 && safe_aborts.load() != 0; }), "callback remains alive after public release until owner detaches and aborts");
    } else if (mode == "close-lock") {
        workers.start([&] {
            hold_reader = true; reader_locks = 0;
            std::byte byte{0xa5}; std::size_t count = 99;
            require(wgc_read(stream, &byte, 1, &count, 3000000000) == WGC_CANCELED && count == 0 && byte == std::byte{0xa5}, "held read observes cancellation without transfer");
        });
        require(wait([] { return reader_held; }), "queue lock held before shutdown admission");
        const auto before = std::chrono::steady_clock::now();
        require(wgc_shutdown_write(stream, 0) == WGC_TIMEOUT && wgc_shutdown_write(stream, 50000000) == WGC_TIMEOUT, "zero and finite shutdown never wait indefinitely on queue mutex");
        require(std::chrono::steady_clock::now() - before >= 50ms && std::chrono::steady_clock::now() - before < 1s, "shutdown queue contention bounded by deadline");
        require(wgc_stream_cancel(stream) == WGC_OK && wgc_shutdown_write(stream, 0) == WGC_CANCELED, "cancellation wins held half-close admission");
        { std::lock_guard lock(observation); release_reader = true; changed.notify_all(); }
        workers.join();
    } else if (mode == "fin-lock" || mode == "close-tail-lock") {
        if (mode == "close-tail-lock") { pressure = true; hold_owner_wait = true; }
        hold_fin_input = true; write_all(stream, bytes);
        if (mode == "close-tail-lock") {
            require(wait([] { return owner_waiting; }), "owner frozen after refusing staged write");
            require(wgc_shutdown_write(stream, 0) == WGC_TIMEOUT, "half-close queued before peer can respond");
            pressure = false;
            { std::lock_guard lock(observation); release_owner = true; changed.notify_all(); }
        }
        require(wait([] { return input_waiting; }), "actual peer FIN held before lwIP input");
        workers.start([&] { hold_reader = true; reader_locks = 0; read_all(stream, bytes); });
        require(wait([] { return reader_held; }), "reader owns queue lock across real FIN callback");
        tail_lock_held = mode == "close-tail-lock";
        { std::lock_guard lock(observation); release_input = true; changed.notify_all(); }
        require(wait([&] { return mode == "fin-lock" ? fin_callbacks.load() != 0 : closing_owned.load() != 0; }), "real FIN or retained tail observed while queue lock held");
        if (mode == "close-tail-lock") {
            std::this_thread::sleep_for(300ms); // allow FIN ACK and timer turns while queue lock remains held
            require(freed.load() == 0, "closing payload pbuf remains owned without early free");
        }
        { std::lock_guard lock(observation); release_reader = true; changed.notify_all(); }
        workers.join(); eof(stream);
        if (mode == "close-tail-lock") require(stream->stream->stats().closing_retained > 0 && freed.load() == 1, "closing pbuf copied and freed exactly once before EOF");
        require(wgc_shutdown_write(stream, 3000000000) == WGC_OK, "passive half-close after buffered data drained");
        if (mode == "fin-lock") {
            require(wait([] { return orderly_frees.load() > 0; }), "LAST_ACK retirement delivered ERR_CLSD");
            require(last_ack.load() > 0, "passive close entered LAST_ACK");
        }
        eof(stream);
    } else if (mode == "close-deferred" || mode == "close-native") {
        pressure = true; close_refusals = mode == "close-deferred" ? 3 : 0; native_close_pending = mode == "close-native";
        write_all(stream, bytes);
        const auto before = std::chrono::steady_clock::now();
        const auto timeout = mode == "close-deferred" ? 50000000U : 0U;
        require(wgc_shutdown_write(stream, timeout) == WGC_TIMEOUT, "bounded shutdown records irreversible request");
        require(std::chrono::steady_clock::now() - before < 1s && (timeout == 0 || std::chrono::steady_clock::now() - before >= 50ms), "half-close preserves original zero or finite deadline");
        // A zero call can lose nonwaiting mutex admission to the actor. Retry
        // only that no-request observation; the queued payload remains blocked.
        const auto admitted_by = std::chrono::steady_clock::now() + 1s;
        while (!stream->stream->stats().close_requested && std::chrono::steady_clock::now() < admitted_by) {
            require(wgc_shutdown_write(stream, 0) == WGC_TIMEOUT, "zero-time shutdown retry never waits or retracts queued data");
            std::this_thread::sleep_for(1ms);
        }
        require(stream->stream->stats().close_requested, "half-close request admitted before later write check");
        std::size_t count = 99;
        require(wgc_write(stream, bytes.data(), 1, &count, 50000000) == WGC_CLOSED && count == 0, "no new bytes after half-close request");
        require(wait([] { return rejected.load() > 0; }), "queued bytes stalled before FIN");
        require(close_attempts.load() == 0, "FIN cannot overtake owned write queue");
        pressure = false;
        require(wgc_shutdown_write(stream, 10000000000) == WGC_OK, "deferred FIN eventually enqueued");
        require(close_attempts.load() >= (mode == "close-deferred" ? 4U : 1U), "controlled close retry path executed");
        if (mode == "close-native") require(close_native.load() == 1, "actual TF_CLOSEPEND timer path exercised");
        read_all(stream, bytes); eof(stream);
        const auto stats = stream->stream->stats();
        require(stats.accepted == bytes.size() && stats.submitted == bytes.size() && stats.consumed == bytes.size(), "all queued bytes precede FIN exactly once");
    } else if (mode == "close-cancel" || mode == "close-parent") {
        pressure = true; auto full = pattern(wgc::stream_write_capacity, 18); write_all(stream, full);
        require(wait([] { return rejected.load() > 0; }), "blocked accepted queue");
        std::atomic<unsigned> started{}; wgc_error read_code{}, close_code{}; std::size_t count = 99; std::byte byte{0xa5};
        Workers interrupted(tunnel); Release interrupted_release;
        interrupted.start([&] { observe_read_wait = true; ++started; read_code = wgc_read(stream, &byte, 1, &count, 10000000000); });
        interrupted.start([&] { ++started; close_code = wgc_shutdown_write(stream, 10000000000); });
        const auto end = std::chrono::steady_clock::now() + 2s;
        while ((!stream->stream->stats().close_requested || started.load() != 2) && std::chrono::steady_clock::now() < end) std::this_thread::sleep_for(1ms);
        require(stream->stream->stats().close_requested && started == 2, "both operations started and half-close waiting behind queued bytes");
        require(wait([] { return read_waits.load() != 0; }), "read admitted and entered its native wait before interruption");
        const auto before = std::chrono::steady_clock::now();
        require((mode == "close-parent" ? wgc_close(tunnel) : wgc_stream_cancel(stream)) == WGC_OK, "interrupt blocked read and half-close");
        interrupted.join();
        require(read_code == WGC_CANCELED && close_code == WGC_CANCELED && count == 0 && byte == std::byte{0xa5}, "cancellation wakes both directions without transfer");
        require(std::chrono::steady_clock::now() - before < 1s, "cancellation bounded independently of peer");
    } else if (mode == "close-reset") {
        write_all(stream, bytes); std::byte byte{0xa5}; std::size_t count = 99;
        require(wgc_read(stream, &byte, 1, &count, 3000000000) == WGC_RESET && count == 0 && byte == std::byte{0xa5}, "reset distinct from orderly EOF");
        require(wgc_shutdown_write(stream, 0) == WGC_RESET, "reset dominates shutdown");
        require(wgc_write(stream, bytes.data(), bytes.size(), &count, 0) == WGC_RESET && count == 0, "reset never reconnects accepted bytes");
    } else {
        expire_timewait = mode == "close-expiry";
        write_all(stream, bytes);
        require(wgc_shutdown_write(stream, 5000000000) == WGC_OK, "write half-close after queued data");
        read_all(stream, bytes); eof(stream);
        require(wgc_shutdown_write(stream, 50000000) == WGC_OK, "shutdown idempotent after success");
        std::size_t count = 99;
        require(wgc_write(stream, bytes.data(), bytes.size(), &count, 50000000) == WGC_CLOSED && count == 0, "half-closed direction stays closed");
        if (mode == "close-expiry") {
            require(wait([] { return expired_time_wait.load() > 0; }), "TIME_WAIT silently freed before next owner drive");
            auto* next = flows.dial(tunnel); write_all(next, bytes); read_all(next, bytes);
            require(wgc_shutdown_write(next, 3000000000) == WGC_OK, "new PCB after silent retirement"); eof(next);
            eof(stream);
            require(wgc_write(stream, bytes.data(), bytes.size(), &count, 50000000) == WGC_CLOSED && count == 0, "old handle cannot feed reused connection");
        } else if (mode != "close-simultaneous") {
            require(wait([] { return detached_time_wait.load() > 0; }), "TIME_WAIT callbacks detached while handle retained");
        }
        if (mode == "close-simultaneous") require(wait([] { return time_wait.load() > 0 || orderly_frees.load() > 0; }), "crossing FINs settle without hanging");
        else require(time_wait.load() > 0, "actual TIME_WAIT transition observed");
    }
    std::printf("fin=%u shutdown_attempts=%u native_deferred=%u last_ack=%u orderly_frees=%u time_wait=%u expired=%u detached=%u\n", fin_callbacks.load(), close_attempts.load(), close_native.load(), last_ack.load(), orderly_frees.load(), time_wait.load(), expired_time_wait.load(), detached_time_wait.load());
}
err_t observe_receive(void* context, tcp_pcb* pcb, pbuf* packet, err_t error) {
    if (released_before_input.load()) ++late_receive;
    if (packet && tail_lock_held.load()) refused_packet.store(packet);
    const auto length = packet ? packet->tot_len : 0;
    auto* tracked = refused_packet.load();
    const auto result = receive_callback.load()(context, pcb, packet, error);
    if (!packet && result == ERR_OK) ++fin_callbacks;
    if (packet && result == ERR_OK && tail_lock_held.load()) ++closing_owned;
    if (packet && result == ERR_MEM) { pbuf* empty{}; (void)refused_packet.compare_exchange_strong(empty, packet); ++refused; }
    if (packet && result == ERR_OK) { received += length; if (packet == tracked) ++retried; }
    notify(); return result;
}
err_t observe_poll(void* context, tcp_pcb* pcb) {
    trace_pcb(pcb, ERR_OK); return poll_callback.load()(context, pcb);
}
}
extern "C" err_t __real_wgc_private_tcp_write(tcp_pcb*, const void*, u16_t, u8_t);
extern "C" pbuf* __real_wgc_private_pbuf_alloc(pbuf_layer, u16_t, pbuf_type);
extern "C" pbuf* __wrap_wgc_private_pbuf_alloc(pbuf_layer layer, u16_t size, pbuf_type type) {
    const bool exhausted = getpid() == client_process && size > 80 && exhaust_on_receive.exchange(false);
    if (exhausted) {
        require(wgc::Owner::on_stack_thread(), "heap pressure control runs only on actor");
        while (heap_block_count < heap_blocks.size()) {
            void* block = mem_malloc(64);
            if (!block) break;
            heap_blocks[heap_block_count++] = block;
        }
        ++heap_exhaustions;
        auto* control = __real_wgc_private_pbuf_alloc(PBUF_RAW, 40, PBUF_RAM);
        if (!control) ++heap_ram_refusals;
        else pbuf_free(control);
    }
    auto* result = __real_wgc_private_pbuf_alloc(layer, size, type);
    if (exhausted && type == PBUF_POOL && result) ++heap_pool_accepts;
    if (!result && getpid() == client_process) ++input_alloc_failures;
    if (exhausted && !result) { release_heap(); notify(); }
    return result;
}
extern "C" void __real_wgc_private_tcp_abort(tcp_pcb*);
extern "C" void __wrap_wgc_private_tcp_abort(tcp_pcb* pcb) {
    if (getpid() == client_process) {
        require(wgc::Owner::on_stack_thread() && !pcb->callback_arg && !pcb->recv && !pcb->sent && !pcb->poll && !pcb->errf, "abort detaches all callback contexts on owner");
        ++safe_aborts; notify();
    }
    __real_wgc_private_tcp_abort(pcb);
}
extern "C" err_t __real_wgc_private_tcp_shutdown(tcp_pcb*, int, int);
extern "C" err_t __wrap_wgc_private_tcp_shutdown(tcp_pcb* pcb, int rx, int tx) {
    if (getpid() != client_process) return __real_wgc_private_tcp_shutdown(pcb, rx, tx);
    require(wgc::Owner::on_stack_thread() && !rx && tx, "only owner half-closes raw PCB");
    ++close_attempts;
    auto refused = close_refusals.load();
    if (refused && close_refusals.compare_exchange_strong(refused, refused - 1)) return ERR_MEM;
    if (native_close_pending.exchange(false)) { tcp_set_flags(pcb, TF_CLOSEPEND); ++close_native; return ERR_OK; }
    const auto result = __real_wgc_private_tcp_shutdown(pcb, rx, tx);
    if (pcb->state == LAST_ACK) ++last_ack;
    notify(); return result;
}
extern "C" void __real_wgc_private_tcp_err(tcp_pcb*, tcp_err_fn);
std::atomic<tcp_err_fn> error_callback{};
void observe_error(void* context, err_t error) {
    if (error == ERR_CLSD) ++orderly_frees;
    error_callback.load()(context, error); notify();
}
extern "C" void __wrap_wgc_private_tcp_err(tcp_pcb* pcb, tcp_err_fn callback) {
    if (callback) { error_callback = callback; __real_wgc_private_tcp_err(pcb, observe_error); }
    else {
        if (pcb->state == TIME_WAIT) ++detached_time_wait;
        __real_wgc_private_tcp_err(pcb, nullptr);
    }
}
extern "C" err_t __wrap_wgc_private_tcp_write(tcp_pcb* pcb, const void* bytes, u16_t count, u8_t flags) {
    ++attempts;
    const bool held = hold_tcp_write.exchange(false);
    if (held) {
        std::unique_lock lock(observation); write_held = true; changed.notify_all();
        (void)changed.wait_for(lock, 5s, [] { return release_write; });
    }
    if (pressure.load()) { ++rejected; notify(); return ERR_MEM; }
    const auto result = __real_wgc_private_tcp_write(pcb, bytes, count, flags);
    if (result == ERR_OK && owner_ready_bytes.load()) owner_submitted += count;
    if (held) { std::lock_guard lock(observation); write_finished = true; changed.notify_all(); }
    notify(); return result;
}
extern "C" err_t __real_wgc_private_tcp_output(tcp_pcb*);
extern "C" err_t __wrap_wgc_private_tcp_output(tcp_pcb* pcb) {
    if (output_pressure.load() && pcb->unsent) { ++output_rejected; notify(); return ERR_MEM; }
    const auto result = __real_wgc_private_tcp_output(pcb); trace_pcb(pcb, result); return result;
}
extern "C" void __real_wgc_private_tcp_recved(tcp_pcb*, u16_t);
extern "C" void __wrap_wgc_private_tcp_recved(tcp_pcb* pcb, u16_t count) {
    credited += count; __real_wgc_private_tcp_recved(pcb, count); notify();
}
extern "C" void __real_wgc_private_tcp_recv(tcp_pcb*, tcp_recv_fn);
extern "C" void __wrap_wgc_private_tcp_recv(tcp_pcb* pcb, tcp_recv_fn callback) {
    if (callback) { tcp_pcb* empty{}; (void)first_pcb.compare_exchange_strong(empty, pcb); receive_callback.store(callback); __real_wgc_private_tcp_recv(pcb, observe_receive); }
    else __real_wgc_private_tcp_recv(pcb, nullptr);
}
extern "C" void __real_wgc_private_tcp_poll(tcp_pcb*, tcp_poll_fn, u8_t);
extern "C" void __wrap_wgc_private_tcp_poll(tcp_pcb* pcb, tcp_poll_fn callback, u8_t interval) {
    if (callback) { poll_callback.store(callback); __real_wgc_private_tcp_poll(pcb, observe_poll, interval); }
    else __real_wgc_private_tcp_poll(pcb, nullptr, interval);
}
extern "C" u8_t __real_wgc_private_pbuf_free(pbuf*);
extern "C" u8_t __wrap_wgc_private_pbuf_free(pbuf* packet) {
    if (packet == refused_packet.load()) ++freed;
    return __real_wgc_private_pbuf_free(packet);
}
extern "C" err_t __real_wgc_private_ip_input(pbuf*, netif*);
extern "C" err_t __wrap_wgc_private_ip_input(pbuf* packet, netif* interface) {
    const unsigned ip = (pbuf_get_at(packet, 0) & 15U) * 4;
    const unsigned tcp = (pbuf_get_at(packet, static_cast<u16_t>(ip + 12)) >> 4) * 4;
    const bool fin = pbuf_get_at(packet, 9) == 6 && (pbuf_get_at(packet, static_cast<u16_t>(ip + 13)) & 1);
    if (pbuf_get_at(packet, 9) == 6 && ((packet->tot_len > ip + tcp && hold_input.exchange(false)) || (fin && hold_fin_input.exchange(false)))) {
        std::unique_lock lock(observation); input_waiting = true; changed.notify_all();
        (void)changed.wait_for(lock, 5s, [] { return release_input; });
    }
    const auto result = __real_wgc_private_ip_input(packet, interface);
    if (heap_block_count) { release_heap(); ++heap_input_progress; notify(); }
    if (tcp_tw_pcbs) {
        ++time_wait;
        if (expire_timewait.exchange(false)) {
            // Same owner thread, before Streams::drive can observe the state.
            // Exercise actual silent TIME_WAIT expiry, not a fake callback.
            for (unsigned i = 0; i < 2 * TCP_MSL / TCP_SLOW_INTERVAL + 4; ++i) tcp_slowtmr();
            require(!tcp_tw_pcbs, "forced real TIME_WAIT retirement"); ++expired_time_wait;
        }
        notify();
    }
    return result;
}
extern "C" wgc::Status __real__ZN3wgc8platform5Mutex4lockEv(wgc::platform::Mutex*);
extern "C" wgc::Status __wrap__ZN3wgc8platform5Mutex4lockEv(wgc::platform::Mutex* mutex) {
    const auto result = __real__ZN3wgc8platform5Mutex4lockEv(mutex);
    if (hold_reader && result == wgc::Status::ok && ++reader_locks == 1) {
        std::unique_lock lock(observation); reader_held = true; changed.notify_all();
        (void)changed.wait_for(lock, 5s, [] { return release_reader; });
    }
    return result;
}
extern "C" wgc::Status __real__ZN3wgc8platform5Mutex8try_lockEv(wgc::platform::Mutex*);
extern "C" wgc::Status __wrap__ZN3wgc8platform5Mutex8try_lockEv(wgc::platform::Mutex* mutex) {
    const auto result = __real__ZN3wgc8platform5Mutex8try_lockEv(mutex);
    if (hold_reader && result == wgc::Status::ok && ++reader_locks == 1) {
        std::unique_lock lock(observation); reader_held = true; changed.notify_all();
        (void)changed.wait_for(lock, 5s, [] { return release_reader; });
    }
    return result;
}
extern "C" wgc::Status __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(wgc::platform::Event*, wgc::Deadline, const wgc::platform::Cancellation&);
extern "C" wgc::Status __wrap__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(wgc::platform::Event* event, wgc::Deadline deadline, const wgc::platform::Cancellation& token) {
    if (observe_read_wait) { ++read_waits; notify(); }
    // Keep the hold armed until the requested bytes have actually left the
    // application queue. Event::wait runs outside the stream queue mutex.
    if (wgc::Owner::on_stack_thread() &&
        owner_submitted.load() >= owner_ready_bytes.load() && hold_owner_wait.exchange(false)) {
        std::unique_lock lock(observation); owner_waiting = true; changed.notify_all();
        (void)changed.wait_for(lock, 5s, [] { return release_owner; });
    }
    if (observe_writer) { std::lock_guard lock(observation); writer_waiting = true; changed.notify_all(); }
    const auto result = __real__ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE(event, deadline, token);
    if (hold_expiry && result == wgc::Status::timed_out) {
        std::unique_lock lock(observation); expiry_held = true; changed.notify_all();
        (void)changed.wait_for(lock, 5s, [] { return release_expiry; });
    }
    return result;
}
extern "C" int __real_socket(int, int, int);
extern "C" int __wrap_socket(int family, int type, int protocol) {
    if ((type & 15) == SOCK_STREAM) { ++tcp_attempts; return -1; }
    ++sockets; const auto fd = __real_socket(family, type, protocol);
    if (fd >= 0 && tiny_socket.load()) {
        int size = 4096; socklen_t length = sizeof(size);
        if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) || setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof(size))) { close(fd); return -1; }
        if (getsockopt(fd, SOL_SOCKET, SO_SNDBUF, &size, &length)) { close(fd); return -1; } tiny_send = size;
        if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, &length)) { close(fd); return -1; } tiny_receive = size;
    }
    return fd;
}
extern "C" int __real_connect(int, const sockaddr*, socklen_t);
extern "C" int __wrap_connect(int fd, const sockaddr* address, socklen_t length) {
    ++connections; return __real_connect(fd, address, length);
}
int main(int argc, char** argv) {
    try {
        require(argc == 2, "case argument"); const std::string_view mode{argv[1]};
        require(socket(AF_INET, SOCK_STREAM, 0) == -1 && tcp_attempts == 1, "positive host TCP interception control");
        int flags = mode == "tiny" ? 2 : 0;
        if (mode == "duplex" || mode == "tiny") flags |= 8;
        if (mode == "retained-reset") flags |= 4;
        if (mode == "close-reset") flags |= 4;
        if (mode == "fin-lock") flags |= 16;
        if (mode == "close-tail-lock" || mode == "close-simultaneous") flags |= 32;
        Fixture fixture(flags); tiny_socket = mode == "tiny";
        Tunnel tunnel; require(wgc_open(&fixture.values.config, &tunnel.value) == WGC_OK && tunnel.value, "open");
        if (mode == "duplex" || mode == "tiny") transfer_case(tunnel.value, mode);
        else if (mode == "slow") slow_case(tunnel.value);
        else if (mode == "pressure" || mode == "timed-ready" || mode == "cancel") pressure_case(tunnel.value, mode);
        else if (mode == "refusal") refusal_case(tunnel.value);
        else if (mode == "mutex" || mode == "control") lock_case(tunnel.value, mode == "control");
        else if (mode == "aggregate" || mode == "aggregate-concurrent") aggregate_case(tunnel.value, mode == "aggregate-concurrent");
        else if (mode == "receive-heap") receive_heap_case(tunnel.value);
        else if (mode == "output") output_case(tunnel.value);
        else if (mode == "read-writer" || mode == "read-owner" || mode == "read-after-timeout") read_lock_case(tunnel.value, mode);
        else if (mode == "retained-cancel" || mode == "retained-reset") retained_case(tunnel.value, mode == "retained-reset");
        else if (mode == "fin-lock" || mode.starts_with("close-")) close_case(tunnel.value, mode);
        else throw std::runtime_error("unknown case");
        require(wgc_close(tunnel.value) == WGC_OK, "close");
        require(sockets == 1 && connections == 1 && tcp_attempts == 0, "one pinned UDP socket/connect and zero host TCP attempts for concurrent streams");
        fixture.finish(); return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "%s\n", error.what()); return 1; }
}
