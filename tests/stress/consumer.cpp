// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "transitions.hpp"
#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <malloc.h>
#include <new>
#include <stdexcept>

namespace { std::atomic<std::size_t> live_cpp{}; }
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

using namespace portable_client;
using namespace portable_client::transitions;
namespace {
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
std::size_t entries(const char* path) {
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(path)) { (void)entry; ++count; }
    return count;
}
void resources(Session& session, unsigned number, const char* phase = "resources") {
    const auto heap = mallinfo2();
    const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - session.began).count();
    const auto threads = entries("/proc/self/task"), handles = entries("/proc/self/fd");
    std::printf("TRANSITION={\"phase\":\"%s\",\"result\":0,\"count\":%u,\"generation\":%u,\"state\":0,\"authenticated\":0,\"terminalError\":0,\"elapsedNs\":%lld,\"liveCppAllocations\":%zu,\"liveHeapBytes\":%zu,\"mappedHeapBytes\":%zu,\"threads\":%zu,\"handles\":%zu}\n", phase, number, session.generation, static_cast<long long>(elapsed), live_cpp.load(), heap.uordblks, heap.hblkhd, threads, handles);
    std::fflush(stdout);
}
void controls(Session& session, const example_profile& profile, unsigned number) {
    const wgc_endpoint endpoint{profile.resolver.address, 7010, 0}; wgc_datagram* value = nullptr;
    require(wgc_udp_open(session.tunnel.get(), &endpoint, &value) == WGC_OK, "control open");
    Datagram flow(value); const std::array<unsigned char, 5> request{1, 0, 0, 0, 0};
    require(wgc_udp_send(flow.get(), request.data(), request.size(), UINT64_C(3000000000)) == WGC_OK, "control send");
    for (unsigned char expected : {0, 1, 1, 3, 2, 255}) {
        unsigned char response = 0; std::size_t count = 0; wgc_endpoint source{};
        require(wgc_udp_recv(flow.get(), &response, 1, &count, &source, UINT64_C(3000000000)) == WGC_OK && count == 1 && response == expected, "loss/reorder integrity");
    }
    unsigned char response = 0; std::size_t count = 0; wgc_endpoint source{};
    const auto began = Clock::now();
    require(wgc_udp_recv(flow.get(), &response, 1, &count, &source, UINT64_C(20000000)) == WGC_TIMEOUT && count == 0 && Clock::now() - began < std::chrono::seconds(1), "loss finite deadline");
    session.event("loss-reorder", WGC_OK, number);
}
// Test-only consumer. Production rekey timers and all protocol code are unchanged.
int soak(example_profile& profile, unsigned seconds, std::string_view identity) {
    Session session; resources(session, 0, "baseline-resources");
    require(session.start(profile.config) == WGC_OK, "open");
    const auto began = Clock::now();
    for (unsigned number = 0; number <= seconds / 10; ++number) {
        std::this_thread::sleep_until(began + std::chrono::seconds(number * 10));
        require(udp(session, profile, identity, number, UINT64_C(3000000000)) == WGC_OK, "UDP echo");
        if (number % 6 == 0) {
            Stream stream;
            require(dial(session, identity, number, profile.local.family, stream) == WGC_OK, "DNS/TCP dial");
            // Deliberately pause consumption after writing a full request.
            std::array<unsigned char, 4096> request{}, response{};
            for (std::size_t i = 0; i < request.size(); ++i) request[i] = static_cast<unsigned char>(i * 37 + 16);
            const auto id = marker(identity, number); std::memcpy(request.data(), id.data(), id.size());
            std::size_t sent = 0, received = 0;
            while (sent < request.size()) {
                std::size_t count = 0;
                require(wgc_write(stream.get(), request.data() + sent, request.size() - sent, &count, UINT64_C(3000000000)) == WGC_OK && count, "burst write"); sent += count;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            while (received < response.size()) {
                std::size_t count = 0;
                require(wgc_read(stream.get(), response.data() + received, std::min<std::size_t>(127, response.size() - received), &count, UINT64_C(3000000000)) == WGC_OK && count, "slow read"); received += count;
            }
            require(request == response, "TCP integrity"); session.event("transfer", WGC_OK, number);
            stream.reset(); controls(session, profile, number);
            // A final public reference can drop after the owner's detach pass.
            // The active TCP timer schedules its next pass within 250ms. Use
            // two fixed periods, proven by the retirement regression, before
            // every unchanged exact resource gate. Never retry a bad sample.
            std::this_thread::sleep_for(std::chrono::milliseconds(500)); resources(session, number);
        }
        const unsigned interval = seconds == 7200 ? 180 : 14;
        if (number && number % interval == 0 && number < seconds / 10) {
            const auto extra = seconds / 10 + number / interval;
            Stream stream;
            require(dial(session, identity, extra, profile.local.family, stream) == WGC_OK && transfer(session, stream, identity, extra) == WGC_OK, "pre-outage active transfer");
            require(session.gate("outage-ready"), "outage barrier");
            std::array<char, 32> response{}; std::size_t count = 0;
            const auto written = wgc_write(stream.get(), identity.data(), 32, &count, UINT64_C(700000000));
            const auto failed = written == WGC_OK ? wgc_read(stream.get(), response.data(), response.size(), &count, UINT64_C(700000000)) : written;
            session.event("outage-error", failed, extra); require(failed != WGC_OK, "observed outage error");
            stream.reset(); require(session.finish(true) == WGC_OK, "outage close");
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            resources(session, extra, "closed-resources");
            require(session.gate("restart-ready"), "restart barrier");
            require(session.start(profile.config) == WGC_OK && udp(session, profile, identity, extra, UINT64_C(3000000000)) == WGC_OK, "same-process protected recovery");
        }
    }
    session.event("rekey-complete", WGC_OK, seconds / 10 + 1);
    require(session.finish() == WGC_OK, "close");
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
    resources(session, seconds / 10 + 1, "closed-resources");
    require(session.gate("finish-ready", "finish\n") && std::fgetc(stdin) == EOF, "finish control");
    session.event("complete", WGC_OK); return 0;
}
}
int main(int argc, char** argv) {
    example_profile profile{};
    struct Wipe { example_profile& value; ~Wipe() { example_wipe(&value, sizeof(value)); } } wipe{profile};
    try {
        std::string_view scenario, identity; unsigned family = 6, seconds = 0;
        for (int i = 1; i < argc; ++i) {
            const std::string_view option(argv[i]); require(i + 1 < argc, "argument"); const std::string_view value(argv[++i]);
            if (option == "--transition") scenario = value;
            else if (option == "--request-id") identity = value;
            else if (option == "--family") { require(value == "4" || value == "6", "family"); family = value == "4" ? 4 : 6; }
            else if (option == "--soak-seconds") { const auto parsed = std::from_chars(value.data(), value.data()+value.size(), seconds); require(parsed.ec == std::errc{} && parsed.ptr == value.data()+value.size() && seconds >= 10 && seconds <= 7200 && seconds % 10 == 0, "duration"); }
            else require(false, "option");
        }
        require(identity.size() == 32 && example_load_mode(&profile, 1, 0), "provisioning");
        example_select_family(&profile, family);
        if (scenario == "rekey" && seconds) return soak(profile, seconds, identity);
        require(supported(scenario), "scenario"); return run(profile, scenario, family, identity);
    } catch (const std::exception& error) { std::fprintf(stderr, "stress failure=%s\n", error.what()); return 1; }
}
