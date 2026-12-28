// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network.hpp"
#include "profile.h"
#include "internal/owner.hpp"
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <mutex>
#include <stdexcept>
#include <thread>

namespace {
std::mutex mutex;
std::condition_variable changed;
bool entered{}, closing{}, released{}, expired{};
int submitted{};
void release() { std::lock_guard lock(mutex); released = true; changed.notify_all(); }
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
}
struct udp_pcb;
struct pbuf;
extern "C" std::int8_t __real_wgc_private_udp_send(udp_pcb*, pbuf*);
extern "C" std::int8_t __wrap_wgc_private_udp_send(udp_pcb* pcb, pbuf* packet) {
    {
        std::unique_lock lock(mutex); entered = true; changed.notify_all();
        if (!changed.wait_for(lock, std::chrono::seconds(2), [] { return released; })) expired = true;
    }
    submitted = __real_wgc_private_udp_send(pcb, packet);
    return static_cast<std::int8_t>(submitted);
}
extern "C" void __real__ZN3wgc5Owner14cancel_streamsEv(wgc::Owner*);
extern "C" void __wrap__ZN3wgc5Owner14cancel_streamsEv(wgc::Owner* owner) {
    { std::lock_guard lock(mutex); closing = true; changed.notify_all(); }
    __real__ZN3wgc5Owner14cancel_streamsEv(owner);
}
int main() {
    using namespace portable_client;
    example_profile profile{};
    struct Wipe { example_profile& p; ~Wipe() { example_wipe(&p, sizeof(p)); } } wipe{profile};
    try {
        require(example_load(&profile, 1), "synthetic provisioning");
        wgc_tunnel* raw = nullptr;
        require(wgc_open(&profile.config, &raw) == WGC_OK, "open"); Tunnel tunnel(raw);
        wgc_error resolved = WGC_INTERNAL, closed = WGC_INTERNAL;
        std::jthread resolver([&] {
            constexpr char name[] = "close.timeout.dns.example.test";
            std::array<wgc_address, 4> answers{}; std::size_t count = 0;
            resolved = wgc_resolve(tunnel.get(), name, sizeof(name)-1, WGC_IPV4, answers.data(), answers.size(), &count, UINT64_C(5000000000));
        });
        std::jthread closer;
        struct Cleanup { ~Cleanup() { release(); } } cleanup;
        {
            std::unique_lock lock(mutex);
            require(changed.wait_for(lock, std::chrono::seconds(2), [] { return entered; }), "actual queued DNS send hold");
        }
        closer = std::jthread([&] { closed = wgc_close(tunnel.get()); });
        bool observed = false;
        {
            std::unique_lock lock(mutex);
            observed = changed.wait_for(lock, std::chrono::seconds(2), [] { return closing; });
        }
        release(); resolver.join(); closer.join();
        std::printf("CLOSE_SEND held=%u closeObserved=%u holdExpired=%u udpStatus=%d resolve=%d close=%d\n", entered, observed, expired, submitted, resolved, closed);
        const bool passed = observed && !expired && closed == WGC_OK && (resolved == WGC_CANCELED || resolved == WGC_CLOSED);
        std::printf("SUMMARY={\"executed\":1,\"passed\":%u,\"failed\":%u,\"skipped\":0,\"observedPendingCalls\":1}\n", passed ? 1U : 0U, passed ? 0U : 1U);
        require(passed, "queued DNS send loses cancellation during close");
        tunnel.reset();
        return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "close-send failure=%s\n", error.what()); return 1; }
}
