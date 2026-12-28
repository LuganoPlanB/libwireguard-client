// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "profile.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <cstdio>
#include <memory>
#include <poll.h>
#include <pthread.h>
#include <stdexcept>
#include <thread>

namespace {
using Clock = std::chrono::steady_clock;
std::atomic<unsigned long long> poll_returns{}, condition_returns{};
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
void idle(const char* phase) {
    const auto p = poll_returns.load(), c = condition_returns.load();
    std::printf("STAGE=%s\n", phase); std::fflush(stdout);
    const auto start = Clock::now();
    std::this_thread::sleep_for(std::chrono::seconds(2));
    std::printf("IDLE={\"stage\":\"%s\",\"seconds\":%.6f,\"pollReturns\":%llu,\"conditionReturns\":%llu}\n", phase,
        std::chrono::duration<double>(Clock::now()-start).count(), poll_returns.load()-p, condition_returns.load()-c);
}
}
extern "C" int __real_poll(pollfd*, nfds_t, int);
extern "C" int __wrap_poll(pollfd* fds, nfds_t size, int timeout) {
    const int result = __real_poll(fds, size, timeout);
    if (timeout != 0 && result >= 0) ++poll_returns;
    return result;
}
extern "C" int __real_pthread_cond_wait(pthread_cond_t*, pthread_mutex_t*);
extern "C" int __wrap_pthread_cond_wait(pthread_cond_t* condition, pthread_mutex_t* mutex) {
    const int result = __real_pthread_cond_wait(condition, mutex);
    if (!result) ++condition_returns;
    return result;
}
extern "C" int __real_pthread_cond_timedwait(pthread_cond_t*, pthread_mutex_t*, const timespec*);
extern "C" int __wrap_pthread_cond_timedwait(pthread_cond_t* condition, pthread_mutex_t* mutex, const timespec* deadline) {
    const int result = __real_pthread_cond_timedwait(condition, mutex, deadline);
    if (!result || result == ETIMEDOUT) ++condition_returns;
    return result;
}
int main() {
    example_profile profile{};
    struct Wipe { example_profile& p; ~Wipe() { example_wipe(&p, sizeof(p)); } } wipe{profile};
    try {
        require(example_load(&profile, 1), "synthetic provisioning");
        wgc_tunnel* raw{}; require(wgc_open(&profile.config, &raw) == WGC_OK, "open");
        std::unique_ptr<wgc_tunnel, decltype(&wgc_release)> tunnel(raw, wgc_release);
        const wgc_endpoint endpoint{profile.resolver.address, 7007, 0};
        wgc_datagram* value{}; require(wgc_udp_open(raw, &endpoint, &value) == WGC_OK, "UDP open");
        std::unique_ptr<wgc_datagram, decltype(&wgc_udp_release)> flow(value, wgc_udp_release);
        std::array<unsigned char, 256> sent{}, received{};
        for (std::size_t i=0; i<sent.size(); ++i) sent[i] = static_cast<unsigned char>(i*37+7);
        std::array<double, 200> latency{};
        for (unsigned round=0; round<210; ++round) {
            const auto begin = Clock::now(); std::size_t count{}; wgc_endpoint source{};
            require(wgc_udp_send(value, sent.data(), sent.size(), UINT64_C(3000000000)) == WGC_OK, "UDP send");
            require(wgc_udp_recv(value, received.data(), received.size(), &count, &source, UINT64_C(3000000000)) == WGC_OK && count == sent.size() && received == sent, "UDP integrity");
            if (round >= 10) latency[round-10] = std::chrono::duration<double, std::micro>(Clock::now()-begin).count();
        }
        idle("idle-before");
        std::puts("STAGE=throughput"); std::fflush(stdout);
        // The independent fixture bounds each connection to ten seconds.
        // Eight separately completed bursts preserve that bound in worker mode.
        constexpr std::size_t total = 1024 * 1024, connections = 8;
        std::array<unsigned char, 4096> block{};
        for (std::size_t i=0; i<block.size(); ++i) block[i] = static_cast<unsigned char>(i*37+11);
        const auto began = Clock::now();
        const auto poll_start = poll_returns.load(), condition_start = condition_returns.load();
        for (std::size_t connection=0; connection<connections; ++connection) {
        wgc_stream* stream_value{}; require(wgc_dial(raw, &endpoint, UINT64_C(3000000000), &stream_value) == WGC_OK, "TCP dial");
        std::unique_ptr<wgc_stream, decltype(&wgc_stream_release)> stream(stream_value, wgc_stream_release);
        std::atomic<bool> write_ok{true};
        std::atomic<std::size_t> written{};
        std::atomic<int> write_error{};
        std::size_t read_bytes{}, mismatches{};
        int read_error{};
        std::jthread writer([&] {
            for (std::size_t offset=0; offset<total;) {
                std::size_t count{};
                const auto result = wgc_write(stream_value, block.data()+offset%block.size(), block.size()-offset%block.size(), &count, UINT64_C(3000000000));
                if (result != WGC_OK || !count) { write_error=result; write_ok=false; return; }
                offset += count;
                written=offset;
            }
        });
        bool read_ok = true;
        std::array<unsigned char, 4096> response{};
        for (std::size_t offset=0; offset<total;) {
            std::size_t count{};
            const auto result = wgc_read(stream_value, response.data(), response.size(), &count, UINT64_C(3000000000));
            if (result != WGC_OK || !count) { read_error=result; read_ok=false; break; }
            for (std::size_t i=0;i<count;++i) if (response[i] != block[(offset+i)%block.size()]) { read_ok=false; ++mismatches; }
            offset += count;
            read_bytes=offset;
        }
        writer.join();
        if (!read_ok || !write_ok)
            std::fprintf(stderr,"TCP counters written=%zu read=%zu writeError=%d readError=%d mismatches=%zu\n",written.load(),read_bytes,write_error.load(),read_error,mismatches);
        require(read_ok && write_ok, "TCP exact byte integrity");
        require(wgc_shutdown_write(stream_value, UINT64_C(3000000000)) == WGC_OK, "TCP write shutdown");
        std::size_t tail{}; unsigned char byte{};
        require(wgc_read(stream_value, &byte, 1, &tail, UINT64_C(3000000000)) == WGC_CLOSED && tail == 0, "independent TCP final receipt before peer cleanup");
        }
        const auto seconds = std::chrono::duration<double>(Clock::now()-began).count();
        const auto polls = poll_returns.load()-poll_start, conditions = condition_returns.load()-condition_start;
        flow.reset(); idle("idle-after");
        require(wgc_close(raw) == WGC_OK, "close"); tunnel.reset();
        std::sort(latency.begin(), latency.end());
        std::printf("BENCH={\"bytesEachDirection\":%zu,\"seconds\":%.6f,\"MiBPerSecondEachDirection\":%.6f,\"udpSamples\":200,\"udpP50Us\":%.3f,\"udpP95Us\":%.3f,\"udpMaxUs\":%.3f,\"pollReturns\":%llu,\"conditionReturns\":%llu,\"integrity\":true}\n",
            total*connections, seconds, 8.0/seconds, latency[99], latency[189], latency.back(), polls, conditions);
        return 0;
    } catch (const std::exception& e) { std::fprintf(stderr, "benchmark failure=%s\n", e.what()); return 1; }
}
