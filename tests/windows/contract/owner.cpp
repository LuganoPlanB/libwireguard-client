// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "internal/owner.hpp"
#include "internal/runtime.hpp"
#include "packets.hpp"
#include "config.hpp"
#include "config_fixture.h"
#include <atomic>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <mutex>
#include <new>
#include <stdexcept>
#include <thread>

using namespace wgc;
namespace {
std::atomic<int> fail_at{}, allocation_calls{}, allocation_kind{};
void require(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
using namespace std::chrono_literals;
struct State {
    std::mutex mutex;
    std::condition_variable changed;
    Owner* owner{};
    bool entered{}, released{}, expired{}, thread_failure{}, throw_command{};
    std::array<std::uint64_t, 16> tokens{};
    std::array<Status, 16> statuses{};
    std::array<std::byte, 16> data{};
    unsigned count{};
    void release() { std::lock_guard lock(mutex); released = true; changed.notify_all(); }
    bool wait(unsigned wanted) {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, 3s, [&] { return count >= wanted; });
    }
};
Status transmit(void*, Packet) noexcept { return Status::closed; }
void command(void* pointer, std::uint64_t token, Status status, std::span<const std::byte> bytes) {
    auto& self = *static_cast<State*>(pointer);
    std::unique_lock lock(self.mutex);
    if (!Owner::on_stack_thread()) self.thread_failure = true;
    if (self.throw_command && token == 99) throw 19;
    if (token == 1) {
        self.entered = true; self.changed.notify_all();
        if (!self.changed.wait_for(lock, 3s, [&] { return self.released; })) self.expired = true;
    }
    if (token == 7 && self.owner->schedule(5, 8) != Status::ok) self.thread_failure = true;
    if (token == 9 && self.owner->schedule(100, 999) != Status::ok) self.thread_failure = true;
    if (self.count < self.tokens.size()) {
        const auto index = self.count++;
        self.tokens[index] = token; self.statuses[index] = status;
        self.data[index] = bytes.empty() ? std::byte{} : bytes[0];
    } else self.thread_failure = true;
    self.changed.notify_all();
}
struct Fixture {
    config_fixture input{};
    std::unique_ptr<ConfigSnapshot> snapshot;
    State state;
    Owner owner;
    Fixture() {
        config_fixture_init(&input);
        require(make_config_snapshot(&input.config, snapshot) == WGC_OK, "owner configuration");
        state.owner = &owner;
    }
    ~Fixture() { state.release(); owner.stop(); }
    ConfigView view() const { return snapshot->view(); }
    void start(ConfigView config) { require(owner.start(config, {transmit, &state, command}) == Status::ok, "owner start"); }
};
Deadline now() {
    platform::Clock clock; Deadline value;
    require(clock.initialize() == Status::ok && clock.now(value) == Status::ok, "owner clock");
    return value;
}
bool wait_ready(Owner& owner) {
    const auto limit = std::chrono::steady_clock::now() + 3s;
    while (!owner.ready() && owner.status() == Status::ok && std::chrono::steady_clock::now() < limit)
        std::this_thread::sleep_for(1ms);
    return owner.ready();
}
void queue_case() {
    Fixture f; auto view = f.view(); view.queue_packet_limit = 4; view.queue_byte_limit = 8192;
    f.start(view); require(wait_ready(f.owner), "owner ready");
    require(f.owner.post({1, {}, {UINT64_MAX}, {}}) == Status::ok, "held command admitted");
    {
        std::unique_lock lock(f.state.mutex);
        require(f.state.changed.wait_for(lock, 3s, [&] { return f.state.entered; }), "held command reached owner");
    }
    for (unsigned index = 0; index < 4; ++index) {
        std::array<std::byte, 4> source{}; source[0] = static_cast<std::byte>(index + 2);
        Packet payload; require(Packet::copy(source, 64, payload) == Status::ok, "owned command payload");
        require(f.owner.post({index + 2, {}, {UINT64_MAX}, std::move(payload)}) == Status::ok, "bounded command admission");
        source.fill(std::byte{0xff});
    }
    require(f.owner.post({20, {}, {UINT64_MAX}, {}}) == Status::exhausted, "command queue bound");
    require(f.owner.stats().queued == 4, "bounded queued snapshot");
    f.state.release(); require(f.state.wait(5), "commands completed");
    f.owner.stop();
    require(!f.state.expired && !f.state.thread_failure, "held cleanup and thread affinity");
    for (unsigned index = 1; index < 5; ++index) {
        require(f.state.tokens[index] == index + 1, "command FIFO");
        require(f.state.data[index] == static_cast<std::byte>(index + 1), "copied payload retained");
    }
}
void timer_case() {
    Fixture f; f.start(f.view()); require(wait_ready(f.owner), "timer owner ready");
    require(f.owner.schedule(5, 8) == Status::denied, "timer is owner-only");
    FlowId id{};
    require(f.owner.permit(FlowKind::stream, {}, {}, id) == Status::denied, "flow policy owner-only");
    require(f.owner.post({7, {}, {UINT64_MAX}, {}}) == Status::ok, "timer command");
    require(f.state.wait(2), "native timer completion");
    require(f.owner.post({9, {}, {UINT64_MAX}, {}}) == Status::ok && f.state.wait(3), "future timer admitted");
    f.owner.stop(); require(!f.state.thread_failure && f.state.tokens[1] == 8, "owner timer affinity");
    Fixture replacement; replacement.start(replacement.view()); require(wait_ready(replacement.owner), "fresh owner generation");
    std::this_thread::sleep_for(150ms);
    { std::scoped_lock lock(f.state.mutex, replacement.state.mutex);
      require(f.state.count == 3 && replacement.state.count == 0, "old timer context removed before restart"); }
    replacement.owner.stop();
}
void expiry_case() {
    Fixture f; f.start(f.view()); require(wait_ready(f.owner), "deadline owner ready");
    const auto time = now();
    require(f.owner.post({2, {time.nanoseconds + 1000000000}, time, {}}) == Status::ok, "expired command admitted");
    require(f.state.wait(1), "expired command settles");
    f.owner.stop(); require(f.state.statuses[0] == Status::timed_out && f.state.data[0] == std::byte{}, "expired command has no bytes");
}
void fault_case() {
    for (int kind = 1; kind <= 2; ++kind) {
        bool reached_success{}; unsigned failures{};
        for (int position = 1; position < 24; ++position) {
            Fixture f;
            allocation_calls = 0; allocation_kind = kind; fail_at = position;
            const auto result = f.owner.start(f.view(), {transmit, &f.state, command});
            fail_at = 0;
            if (result == Status::ok) {
                require(wait_ready(f.owner), "fault-free owner readiness"); f.owner.stop(); reached_success = true; break;
            }
            ++failures; f.owner.stop();
            // std::nothrow allocations contain every allocator exception and
            // report null, so those native owners correctly return exhausted.
            require(kind == 1 ? result == Status::exhausted :
                result == Status::system_error || (position > 1 && result == Status::exhausted), "owner allocation exception status");
            Owner retry; require(retry.start(f.view(), {transmit, &f.state, command}) == Status::ok && wait_ready(retry), "rollback frees owner slot");
            retry.stop();
        }
        require(reached_success && failures >= 1, "all owner allocation stages exercised");
    }
}
}
void* operator new(std::size_t size) {
    if (fail_at > 0 && ++allocation_calls == fail_at) {
        if (allocation_kind == 1) throw std::bad_alloc{};
        throw 19;
    }
    if (void* pointer = std::malloc(size ? size : 1)) return pointer;
    throw std::bad_alloc{};
}
void operator delete(void* pointer) noexcept { std::free(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { std::free(pointer); }
int main(int argc, char** argv) {
    try {
        require(argc == 2, "owner case argument");
        if (std::strcmp(argv[1], "queues") == 0) queue_case();
        else if (std::strcmp(argv[1], "timers") == 0) timer_case();
        else if (std::strcmp(argv[1], "deadlines") == 0) expiry_case();
        else if (std::strcmp(argv[1], "faults") == 0) fault_case();
        else throw std::runtime_error("unknown owner case");
        std::puts("RESULT owner passed=1 failed=0 skipped=0"); return 0;
    } catch (const std::exception& error) { fail_at = 0; std::fprintf(stderr, "owner contract: %s\n", error.what()); return 1; }
    catch (...) { fail_at = 0; std::fputs("owner contract: contained unexpected failure\n", stderr); return 1; }
}
