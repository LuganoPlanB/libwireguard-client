// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include "profile.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <new>
#include <stdexcept>
#include <thread>

thread_local unsigned stress_wait_bit{};
std::atomic<unsigned> stress_waits{};
namespace {
using Clock = std::chrono::steady_clock;
std::atomic<std::size_t> live{};
thread_local unsigned fail_after{};
std::int64_t maximum_settle_us{};
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
struct NativeHandle {
    HANDLE value{};
    ~NativeHandle() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); }
};
struct ThreadIdentity {
    DWORD id{}; std::uint64_t created{};
    bool operator==(const ThreadIdentity&) const = default;
};
struct Counts {
    DWORD handles{}, threads{}; std::size_t allocations{}, memory{};
    std::array<ThreadIdentity, 128> identities{};
};
Counts snapshot() {
    Counts value;
    const auto process = GetCurrentProcess();
    require(GetProcessHandleCount(process, &value.handles) != 0, "handle measurement");
    PROCESS_MEMORY_COUNTERS_EX memory{};
    require(GetProcessMemoryInfo(process, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory)) != 0, "private memory measurement");
    value.memory = memory.PrivateUsage; value.allocations = live.load();
    const NativeHandle threads{CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)};
    require(threads.value != INVALID_HANDLE_VALUE, "thread snapshot");
    THREADENTRY32 entry{}; entry.dwSize = sizeof(entry);
    require(Thread32First(threads.value, &entry) != 0, "thread enumeration");
    bool main = false;
    do {
        if (entry.th32OwnerProcessID != GetCurrentProcessId()) continue;
        const NativeHandle thread{OpenThread(THREAD_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, entry.th32ThreadID)};
        if (!thread.value) {
            // A snapshot entry can retire before inspection. Other query errors
            // leave identity coverage unknown and must fail the measurement.
            require(GetLastError() == ERROR_INVALID_PARAMETER, "thread identity access");
            continue;
        }
        const auto owner = GetProcessIdOfThread(thread.value);
        require(owner != 0, "thread process identity query");
        if (owner != GetCurrentProcessId()) continue;
        const auto state = WaitForSingleObject(thread.value, 0);
        if (state == WAIT_OBJECT_0) continue;
        require(state == WAIT_TIMEOUT, "thread liveness wait");
        FILETIME created{}, exited{}, kernel{}, user{};
        require(GetThreadTimes(thread.value, &created, &exited, &kernel, &user) != 0, "thread creation identity");
        // ExitTime is undefined for a live thread. Liveness came from the
        // documented zero-time wait; only the creation timestamp is consumed.
        require(value.threads < value.identities.size(), "bounded thread identity storage");
        value.identities[value.threads++] = {entry.th32ThreadID,
            (static_cast<std::uint64_t>(created.dwHighDateTime) << 32) | created.dwLowDateTime};
        main = main || entry.th32ThreadID == GetCurrentThreadId();
    } while (Thread32Next(threads.value, &entry));
    require(GetLastError() == ERROR_NO_MORE_FILES && main, "complete thread enumeration includes main");
    return value;
}
void print(const char* label, Counts value) {
    std::printf("RESOURCE %s handles=%lu threads=%lu liveCpp=%zu privateBytes=%zu\n", label,
        value.handles, value.threads, value.allocations, value.memory);
    std::fflush(stdout);
}
void print_threads(const char* label, const Counts& value) {
    for (DWORD i = 0; i < value.threads; ++i) {
        const auto identity = value.identities[i];
        std::printf("THREAD %s id=%lu created=%llu main=%u\n", label, identity.id,
            static_cast<unsigned long long>(identity.created), identity.id == GetCurrentThreadId() ? 1U : 0U);
    }
}
bool baseline_threads(const Counts& value, const Counts& baseline) {
    bool main = false;
    for (DWORD i = 0; i < value.threads; ++i) {
        const auto identity = value.identities[i];
        bool known = false;
        for (DWORD j = 0; j < baseline.threads; ++j) known = known || identity == baseline.identities[j];
        if (!known) return false;
        main = main || identity.id == GetCurrentThreadId();
    }
    return main;
}
bool exact(const Counts& value, const Counts& baseline) {
    return value.handles == baseline.handles && baseline_threads(value, baseline) && value.allocations == baseline.allocations;
}
Counts settled(Counts baseline) {
    const auto began = Clock::now(); const auto deadline = began + std::chrono::seconds(2);
    Counts value;
    do {
        value = snapshot();
        const auto observed = Clock::now();
        if (exact(value, baseline)) {
            require(observed <= deadline, "successful resource settlement deadline");
            maximum_settle_us = std::max(maximum_settle_us,
                static_cast<std::int64_t>(std::chrono::duration_cast<std::chrono::microseconds>(observed-began).count()));
            return value;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    } while (Clock::now() < deadline);
    print("expected", baseline); print("unsettled", value);
    throw std::runtime_error("warmed resource identities did not settle");
}
struct TunnelDrop { void operator()(wgc_tunnel* p) const { if (p) { (void)wgc_close(p); wgc_release(p); } } };
struct FlowDrop { void operator()(wgc_datagram* p) const { if (p) { (void)wgc_udp_cancel(p); wgc_udp_release(p); } } };
struct StreamDrop { void operator()(wgc_stream* p) const { if (p) { (void)wgc_stream_cancel(p); wgc_stream_release(p); } } };
using Tunnel = std::unique_ptr<wgc_tunnel, TunnelDrop>;
using Flow = std::unique_ptr<wgc_datagram, FlowDrop>;
using Stream = std::unique_ptr<wgc_stream, StreamDrop>;
Tunnel open(example_profile& profile) {
    wgc_tunnel* raw{}; const auto code = wgc_open(&profile.config, &raw); Tunnel value(raw);
    require(code == WGC_OK && raw, "open/reopen"); return value;
}
wgc_endpoint destination(example_profile& profile, unsigned last = 1) {
    auto endpoint = profile.resolver; endpoint.port = 7007;
    endpoint.address.octets[profile.local.family == WGC_IPV4 ? 3 : 15] = static_cast<std::uint8_t>(last);
    return endpoint;
}
void limits(example_profile& profile) {
    auto tunnel = open(profile);
    const auto endpoint = destination(profile);
    std::array<Flow, 32> flows;
    for (auto& flow : flows) {
        wgc_datagram* raw{}; const auto status = wgc_udp_open(tunnel.get(), &endpoint, &raw); flow.reset(raw);
        require(status == WGC_OK && raw, "32 UDP slots");
    }
    wgc_datagram* extra{};
    require(wgc_udp_open(tunnel.get(), &endpoint, &extra) == WGC_RESOURCE && !extra, "33rd UDP denied");
    require(wgc_udp_cancel(flows[0].get()) == WGC_OK, "cancel retained flow");
    require(wgc_udp_open(tunnel.get(), &endpoint, &extra) == WGC_RESOURCE && !extra, "retained canceled slot counted");
    flows[0].reset();
    // Release requests cancellation; only the owner can detach the PCB and
    // publish retired. Admission is nonwaiting and may see RESOURCE until then.
    const auto retiring = Clock::now(); const auto deadline = retiring + std::chrono::seconds(2);
    Clock::time_point admitted{};
    unsigned attempts = 0;
    for (;;) {
        extra = reinterpret_cast<wgc_datagram*>(std::uintptr_t{1}); ++attempts;
        const auto status = wgc_udp_open(tunnel.get(), &endpoint, &extra);
        if (status == WGC_OK) { admitted = Clock::now(); require(extra != nullptr, "reused slot publishes handle"); break; }
        require(status == WGC_RESOURCE && !extra, "retiring quota clears refused output");
        require(Clock::now() < deadline, "released quota retirement deadline");
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    Flow recovered(extra);
    require(admitted <= deadline, "successful quota retirement deadline");
    require(wgc_close(tunnel.get()) == WGC_OK, "quota cleanup");
    std::puts("RESULT limits slots=32 plusOne=resource retained=resource recovered=1");
    std::printf("RESULT retirement attempts=%u elapsedUs=%lld\n", attempts,
        static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(admitted-retiring).count()));
}
void allocation_faults(example_profile& profile, Counts baseline) {
    unsigned failed = 0, succeeded = 0, attempts = 0;
    for (unsigned ordinal = 1; ordinal <= 128; ++ordinal) {
        ++attempts;
        wgc_tunnel* raw{}; fail_after = ordinal;
        const auto code = wgc_open(&profile.config, &raw); fail_after = 0;
        { Tunnel tunnel(raw);
          if (code == WGC_RESOURCE) { ++failed; require(!raw, "failed open publishes no handle"); }
          else { ++succeeded; require(code == WGC_OK && raw, "allocation failure status"); require(wgc_close(raw) == WGC_OK, "successful fault-sweep cleanup"); }
        }
        (void)settled(baseline);
        { auto retry = open(profile); require(wgc_close(retry.get()) == WGC_OK, "rollback permits retry"); }
        (void)settled(baseline);
        if (succeeded) break;
    }
    require(failed && succeeded, "allocation sweep must reach failure and success");
    std::printf("RESULT allocations attempts=%u failedAsResource=%u succeeded=%u retries=%u\n", attempts, failed, succeeded, attempts);
}
void echo(wgc_tunnel* tunnel, const wgc_endpoint& endpoint, unsigned char marker) {
    wgc_stream* raw{}; const auto status = wgc_dial(tunnel, &endpoint, UINT64_C(5000000000), &raw); Stream stream(raw);
    require(status == WGC_OK && raw, "independent TCP connect");
    std::array<unsigned char, 4096> payload{}, reply{}; payload.fill(marker);
    for (std::size_t at = 0; at < payload.size();) {
        std::size_t count{};
        require(wgc_write(raw, payload.data() + at, payload.size() - at, &count, UINT64_C(1000000000)) == WGC_OK && count && count <= payload.size() - at, "TCP marker write");
        at += count;
    }
    for (std::size_t at = 0; at < reply.size();) {
        std::size_t count{};
        require(wgc_read(raw, reply.data() + at, reply.size() - at, &count, UINT64_C(5000000000)) == WGC_OK && count && count <= reply.size() - at, "TCP marker response");
        at += count;
    }
    require(reply == payload, "TCP marker exact bytes");
}
void barrier(const char* label) {
    std::printf("BARRIER %s\n", label); std::fflush(stdout);
    char line[16]{}; require(std::fgets(line, sizeof(line), stdin) && std::strcmp(line, "continue\n") == 0, "private transition command");
}
void recovery(example_profile& profile) {
    auto tunnel = open(profile); const auto endpoint = destination(profile);
    wgc_datagram* historical{};
    require(wgc_udp_open(tunnel.get(), &endpoint, &historical) == WGC_OK && historical, "historical flow before outage");
    Flow old_flow(historical);
    echo(tunnel.get(), endpoint, 0x41);
    barrier("outage");
    wgc_stream* raw{}; const auto began = Clock::now();
    const auto result = wgc_dial(tunnel.get(), &endpoint, UINT64_C(200000000), &raw); Stream failed(raw);
    const auto elapsed = Clock::now() - began;
    require(result == WGC_TIMEOUT && !raw && elapsed >= std::chrono::milliseconds(200) && elapsed < std::chrono::seconds(1), "peer outage exact timeout and deadline");
    wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
    require(wgc_status(tunnel.get(), &status) == WGC_OK && status.terminal_error == WGC_OK, "outage did not latch an unrelated transport error");
    std::printf("STATUS outage beforeCancel state=%u terminal=%d\n", status.state, status.terminal_error);
    require(wgc_cancel(tunnel.get()) == WGC_OK, "outage cancellation");
    const auto closing = Clock::now();
    const auto closed = wgc_close(tunnel.get());
    const auto close_us = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-closing).count();
    require(closed == WGC_OK && close_us < 1000000, "outage close without unrelated transport error within one second");
    require(wgc_status(tunnel.get(), &status) == WGC_OK && status.state == WGC_STATE_CLOSED && status.terminal_error == WGC_CANCELED, "outage final closed with explicit cancellation");
    std::printf("STATUS outage afterClose state=%u terminal=%d close=%d closeUs=%lld\n", status.state, status.terminal_error, closed, static_cast<long long>(close_us));
    barrier("restart");
    auto fresh = open(profile);
    auto historical_closed = [&] {
        unsigned char byte = 0xa5; std::size_t count = 99; wgc_endpoint source = endpoint;
        const auto read = wgc_udp_recv(old_flow.get(), &byte, 1, &count, &source, 0);
        require((read == WGC_CLOSED || read == WGC_CANCELED) && count == 0 && byte == 0xa5 && source.address.family == 0 && source.port == 0,
            "historical receive cannot complete on reopened generation");
        const auto send = wgc_udp_send(old_flow.get(), &byte, 1, 0);
        require(send == WGC_CLOSED || send == WGC_CANCELED, "historical send cannot access reopened generation");
    };
    historical_closed(); echo(fresh.get(), endpoint, 0x42); historical_closed();
    require(wgc_close(fresh.get()) == WGC_OK, "recovered generation close");
    std::puts("RESULT historical-flow before-transfer=closed after-transfer=closed outputs-cleared=1");
    std::printf("RESULT recovery before=1 outage=%d elapsedUs=%lld after=1 closed=1\n", result,
        static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count()));
}
void cycles(example_profile& profile, Counts baseline) {
    Counts peak = baseline; std::int64_t maximum_close_us = 0;
    for (unsigned cycle = 0; cycle < 1000; ++cycle) {
        {
            auto tunnel = open(profile); const auto endpoint = destination(profile);
            wgc_datagram* raw{}; require(wgc_udp_open(tunnel.get(), &endpoint, &raw) == WGC_OK, "cycle UDP open"); Flow flow(raw);
            stress_waits = 0; std::atomic<unsigned> done{};
            std::array<wgc_error, 3> results{WGC_INTERNAL, WGC_INTERNAL, WGC_INTERNAL};
            std::jthread dns([&] {
                stress_wait_bit = 1; wgc_address answer{}; std::size_t count{};
                constexpr char name[] = "cycle.timeout.dns.example.test";
                results[0] = wgc_resolve(tunnel.get(), name, sizeof(name)-1, profile.local.family, &answer, 1, &count, UINT64_C(3000000000)); done.fetch_or(1);
            });
            std::jthread tcp([&] {
                stress_wait_bit = 2; const auto silent = destination(profile, 5); wgc_stream* stream{};
                results[1] = wgc_dial(tunnel.get(), &silent, UINT64_C(3000000000), &stream); Stream cleanup(stream); done.fetch_or(2);
            });
            std::jthread udp([&] {
                stress_wait_bit = 4; char byte{}; std::size_t count{}; wgc_endpoint source{};
                results[2] = wgc_udp_recv(flow.get(), &byte, 1, &count, &source, UINT64_C(3000000000)); done.fetch_or(4);
            });
            const auto deadline = Clock::now() + std::chrono::seconds(2);
            while (stress_waits.load() != 7 && !done.load() && Clock::now() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            const bool outstanding = stress_waits.load() == 7 && done.load() == 0;
            const auto active = snapshot();
            peak.handles = std::max(peak.handles, active.handles); peak.threads = std::max(peak.threads, active.threads);
            peak.allocations = std::max(peak.allocations, active.allocations); peak.memory = std::max(peak.memory, active.memory);
            const auto began = Clock::now();
            wgc_error actor_result = WGC_INTERNAL; std::atomic<bool> go{};
            std::jthread actor([&] {
                while (!go.load()) std::this_thread::yield();
                actor_result = cycle % 2 ? wgc_cancel(tunnel.get()) : wgc_close(tunnel.get());
            });
            go = true; const auto closed = wgc_close(tunnel.get()); actor.join(); dns.join(); tcp.join(); udp.join();
            const auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - began).count();
            maximum_close_us = std::max(maximum_close_us, static_cast<std::int64_t>(elapsed));
            require(outstanding && closed == WGC_OK && done == 7 && elapsed < 1000000, "observed three pending calls settle within one second");
            require(actor_result == WGC_OK || actor_result == WGC_CLOSED, "concurrent close/cancel");
            for (const auto result : results) require(result == WGC_CANCELED || result == WGC_CLOSED, "pending call canceled/closed");
            require(wgc_close(tunnel.get()) == WGC_OK, "repeated close");
        }
        const auto final = settled(baseline);
        // The CRT and native crypto may keep warmed heap arenas. Bound committed
        // private bytes separately from exact handles/threads/C++ ownership.
        require(final.memory <= baseline.memory + 16 * 1024 * 1024, "private memory exceeds warmed 16 MiB allowance");
        if (cycle % 100 == 99) print("settled", final);
    }
    print("peak", peak); const auto final = settled(baseline); print("final", final); print_threads("final", final);
    std::printf("RESULT cycles executed=1000 passed=1000 observedPending=3000 closeMaxUs=%lld settleMaxUs=%lld failed=0 skipped=0\n",
        static_cast<long long>(maximum_close_us), static_cast<long long>(maximum_settle_us));
}
}
void* operator new(std::size_t size) {
    if (fail_after && --fail_after == 0) throw std::bad_alloc();
    if (void* p = std::malloc(size ? size : 1)) { ++live; return p; } throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* p) noexcept { if (p) { --live; std::free(p); } }
void operator delete[](void* p) noexcept { ::operator delete(p); }
void operator delete(void* p, std::size_t) noexcept { ::operator delete(p); }
void operator delete[](void* p, std::size_t) noexcept { ::operator delete(p); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { try { return ::operator new(size); } catch (...) { return nullptr; } }
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept { try { return ::operator new(size); } catch (...) { return nullptr; } }
void operator delete(void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept { ::operator delete(p); }
int main(int argc, char** argv) {
    example_profile profile{};
    struct Wipe { example_profile& p; ~Wipe() { example_wipe(&p, sizeof(p)); } } wipe{profile};
    try {
        require(argc == 3 && example_load_mode(&profile, 1, 0), "synthetic private provisioning");
        if (std::strcmp(argv[2], "6") == 0) example_select_family(&profile, WGC_IPV6);
        else require(std::strcmp(argv[2], "4") == 0, "explicit inner family");
        if (std::strcmp(argv[1], "recovery") == 0) { recovery(profile); return 0; }
        std::puts("RESULT stress warmup=10");
        for (unsigned i = 0; i < 10; ++i) { auto tunnel = open(profile); require(wgc_close(tunnel.get()) == WGC_OK, "warmup close"); }
        (void)snapshot(); const auto baseline = snapshot(); print("baseline", baseline); print_threads("baseline", baseline);
        if (std::strcmp(argv[1], "retained-handle") == 0) {
            const auto handle = CreateEventW(nullptr, TRUE, FALSE, nullptr); require(handle != nullptr, "retained control creation");
            const auto retained = snapshot(); const bool rejected = !exact(retained, baseline);
            CloseHandle(handle); (void)settled(baseline);
            require(rejected && retained.handles == baseline.handles + 1, "retained handle detector blind");
            std::puts("DETECTED retained-handle resources-restored=1");
            {
                std::atomic<bool> entered{};
                std::jthread held([&](std::stop_token stop) {
                    entered = true;
                    while (!stop.stop_requested()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                });
                const auto deadline = Clock::now() + std::chrono::seconds(1);
                while (!entered.load() && Clock::now() < deadline) std::this_thread::yield();
                require(entered && !baseline_threads(snapshot(), baseline), "retained thread identity detector blind");
            }
            (void)settled(baseline);
            std::puts("DETECTED retained-thread identities-restored=1"); return 1;
        }
        require(std::strcmp(argv[1], "cycles") == 0, "stress mode");
        limits(profile); (void)settled(baseline);
        allocation_faults(profile, baseline); cycles(profile, baseline);
        return 0;
    } catch (const std::exception& error) { fail_after = 0; std::fprintf(stderr, "FAIL stress: %s\n", error.what()); return 2; }
}
