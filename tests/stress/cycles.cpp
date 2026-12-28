// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network.hpp"
#include "profile.h"
#include "quiescence.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <malloc.h>
#include <new>
#include <poll.h>
#include <stdexcept>
#include <thread>

namespace {
std::atomic<std::size_t> live_cpp{};
std::atomic<unsigned> waits{}, settled{};
thread_local unsigned wait_mask = 0;
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
std::size_t entries(const char* path) {
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(path)) { (void)entry; ++count; }
    return count;
}
struct Counts { std::size_t allocations, heap, mapped, threads, handles; };
Counts snapshot() {
    const auto threads = entries("/proc/self/task"), handles = entries("/proc/self/fd");
    const auto info = mallinfo2();
    return {live_cpp.load(), info.uordblks, info.hblkhd, threads, handles};
}
void print(unsigned cycle, Counts value) {
    std::printf("RESOURCE={\"cycle\":%u,\"liveCppAllocations\":%zu,\"liveHeapBytes\":%zu,\"mappedHeapBytes\":%zu,\"threads\":%zu,\"handles\":%zu}\n", cycle, value.allocations, value.heap, value.mapped, value.threads, value.handles);
    std::fflush(stdout);
}
}
void* operator new(std::size_t size) {
    if (void* p = std::malloc(size ? size : 1)) { ++live_cpp; return p; }
    throw std::bad_alloc();
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* pointer) noexcept { if (pointer) { --live_cpp; std::free(pointer); } }
void operator delete[](void* pointer) noexcept { ::operator delete(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { ::operator delete(pointer); }
void operator delete[](void* pointer, std::size_t) noexcept { ::operator delete(pointer); }
void* operator new(std::size_t size, const std::nothrow_t&) noexcept { try { return ::operator new(size); } catch (...) { return nullptr; } }
void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept { return ::operator new(size, tag); }
void operator delete(void* pointer, const std::nothrow_t&) noexcept { ::operator delete(pointer); }
void operator delete[](void* pointer, const std::nothrow_t&) noexcept { ::operator delete(pointer); }
extern "C" int __real_poll(pollfd*, nfds_t, int);
extern "C" int __wrap_poll(pollfd* descriptors, nfds_t count, int timeout) {
    if (wait_mask && timeout != 0) waits.fetch_or(wait_mask);
    return __real_poll(descriptors, count, timeout);
}
int main() {
    using namespace portable_client;
    using Clock = std::chrono::steady_clock;
    example_profile profile{};
    struct Wipe { example_profile& p; ~Wipe() { example_wipe(&p, sizeof(p)); } } wipe{profile};
    try {
        require(example_load(&profile, 1), "synthetic provisioning");
        require(test_quiescence::warm_runtime(), "runtime warmup task did not leave procfs");
        const auto initial = snapshot();
        Counts baseline{};
        const auto began = Clock::now();
        for (unsigned cycle = 0; cycle < 1010; ++cycle) {
            {
                wgc_tunnel* raw_tunnel = nullptr;
                require(wgc_open(&profile.config, &raw_tunnel) == WGC_OK, "open"); Tunnel tunnel(raw_tunnel);
                const wgc_endpoint endpoint{profile.resolver.address, 7007, 0};
                wgc_datagram* raw_flow = nullptr;
                require(wgc_udp_open(tunnel.get(), &endpoint, &raw_flow) == WGC_OK, "UDP open"); Datagram flow(raw_flow);
                waits = 0; settled = 0;
                std::array<wgc_error, 3> results{WGC_INTERNAL, WGC_INTERNAL, WGC_INTERNAL};
                const auto lookup_name = std::string("cycle-") + std::to_string(cycle) + ".timeout.dns.example.test";
                std::jthread dns([&] {
                    wait_mask = 1; std::array<wgc_address, 4> addresses{}; std::size_t count = 0;
                    results[0] = wgc_resolve(tunnel.get(), lookup_name.data(), lookup_name.size(), WGC_IPV4, addresses.data(), addresses.size(), &count, UINT64_C(3000000000)); settled.fetch_or(1);
                });
                std::jthread tcp([&] {
                    wait_mask = 2; wgc_endpoint silent = endpoint; silent.address.octets[3] = 5;
                    wgc_stream* raw_stream = nullptr;
                    results[1] = wgc_dial(tunnel.get(), &silent, UINT64_C(3000000000), &raw_stream);
                    Stream stream(raw_stream); settled.fetch_or(2);
                });
                std::jthread udp([&] {
                    wait_mask = 4; char byte = 0; std::size_t count = 0; wgc_endpoint source{};
                    results[2] = wgc_udp_recv(flow.get(), &byte, 1, &count, &source, UINT64_C(3000000000)); settled.fetch_or(4);
                });
                const auto deadline = Clock::now() + std::chrono::seconds(2);
                while (waits.load() != 7 && !settled.load() && Clock::now() < deadline) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                const bool outstanding = waits.load() == 7 && settled.load() == 0;
                const auto closing = Clock::now(); const auto closed = wgc_close(tunnel.get());
                dns.join(); tcp.join(); udp.join();
                require(outstanding && closed == WGC_OK && settled.load() == 7 && Clock::now() - closing < std::chrono::seconds(1), "three observed pending calls settle on close");
                for (std::size_t index = 0; index < results.size(); ++index)
                    if (results[index] != WGC_CANCELED && results[index] != WGC_CLOSED)
                        throw std::runtime_error("cancellation result cycle=" + std::to_string(cycle) + " operation=" + std::to_string(index) + " result=" + std::to_string(results[index]));
                flow.reset(); tunnel.reset();
            }
            const auto first = snapshot();
            require(first.allocations == initial.allocations && first.handles == initial.handles, "immediate allocation/descriptor baseline including warmup");
            const auto quiescing = Clock::now();
            const bool quiet = test_quiescence::tasks_settled(initial.threads);
            const auto counts = snapshot();
            if (first.threads != initial.threads || !quiet)
                std::printf("QUIESCENCE cycle=%u firstThreads=%zu finalThreads=%zu expectedThreads=%zu elapsedUs=%lld\n", cycle, first.threads, counts.threads, initial.threads, static_cast<long long>(std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-quiescing).count()));
            require(quiet && counts.allocations == initial.allocations && counts.handles == initial.handles && counts.threads == initial.threads, "exact settled resources including warmup");
            if (cycle == 9) { baseline = counts; print(0, counts); }
            if (cycle >= 10) {
                if (counts.allocations != baseline.allocations || counts.threads != baseline.threads || counts.handles != baseline.handles || counts.heap + counts.mapped > baseline.heap + baseline.mapped + 262144) {
                    print(cycle - 9, counts); print(0, baseline);
                }
                require(counts.allocations == baseline.allocations && counts.threads == baseline.threads && counts.handles == baseline.handles && counts.heap + counts.mapped <= baseline.heap + baseline.mapped + 262144, "quiescent resources exceed bound");
                if ((cycle - 9) % 100 == 0) print(cycle - 9, counts);
            }
        }
        std::printf("SUMMARY={\"executed\":1000,\"passed\":1000,\"failed\":0,\"skipped\":0,\"warmupCycles\":10,\"observedPendingCalls\":3030,\"elapsedSeconds\":%.3f}\n", std::chrono::duration<double>(Clock::now()-began).count());
        return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "stress-cycle failure=%s\n", error.what()); return 1; }
}
