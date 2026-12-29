// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "platform/windows/native.hpp"
#include "faults.hpp"
#include <tlhelp32.h>
#include <array>
#include <cstdio>
#include <memory>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>

using namespace wgc;
using namespace wgc::platform;
using namespace wgc::platform::windows_detail;
namespace {
void check(bool value, const std::source_location& loc = std::source_location::current()) {
    if (!value) throw std::runtime_error("control assertion at line " + std::to_string(loc.line()));
}
void require(Status value, Status expected = Status::ok,
             const std::source_location& loc = std::source_location::current()) {
    if (value != expected) throw std::runtime_error("control status at line " + std::to_string(loc.line()) +
        ": actual=" + std::to_string(static_cast<int>(value)) + " expected=" + std::to_string(static_cast<int>(expected)));
}
std::uint64_t now() { Deadline out; require(monotonic(out)); return out.nanoseconds; }
Handle gate() {
    Handle handle(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    check(handle.get() != nullptr); return handle;
}
void wait_gate(HANDLE handle) { check(::WaitForSingleObject(handle, 2000) == WAIT_OBJECT_0); }
struct Observation {
    Handle entered{::CreateEventW(nullptr, FALSE, FALSE, nullptr)}, ready{gate()}, release{gate()};
    faults::WaitObservation data;
    explicit Observation(bool held = false) {
        check(entered.get() != nullptr);
        data.entered = entered.get(); data.ready = ready.get(); data.release = release.get(); data.hold_return = held;
        check(faults::observation.exchange(&data) == nullptr);
    }
    ~Observation() { unblock(); faults::observation = nullptr; }
    void unblock() noexcept { (void)::SetEvent(release.get()); }
    void await_calls(unsigned target) {
        const auto limit = ::GetTickCount64() + 2000;
        while (data.calls.load() < target) {
            const auto time = ::GetTickCount64(); check(time < limit);
            const auto result = ::WaitForSingleObject(entered.get(), static_cast<DWORD>(limit - time));
            check(result == WAIT_OBJECT_0 || data.calls.load() >= target);
        }
    }
    void settled() { check(data.inflight == 0 && !data.gate_timeout); }
};
struct Waiter {
    Observation& observed;
    Cancellation& cancel;
    Event event;
    Thread worker;
    Status result{Status::system_error};
    std::uint64_t deadline{UINT64_MAX};
    int* publication{};
    int value{};
    bool* cleanup_settled{};
    Waiter(Observation& observation, Cancellation& token) : observed(observation), cancel(token) {
        require(event.initialize());
    }
    ~Waiter() {
        cancel.request(); observed.unblock(); const auto joined = worker.join();
        if (cleanup_settled) *cleanup_settled = joined == Status::ok && result == Status::cancelled &&
            observed.data.inflight == 0 && !observed.data.gate_timeout;
    }
    static void run(void* context) {
        auto& self = *static_cast<Waiter*>(context);
        self.result = self.event.wait({self.deadline}, self.cancel);
        if (self.result == Status::ok && self.publication) self.value = *self.publication;
    }
    void start() { require(worker.start(run, this)); }
    void join() { observed.unblock(); require(worker.join()); }
};
struct Actor {
    HANDLE start;
    Event* event;
    Cancellation* cancel;
    Handle arrived{gate()};
    Thread worker;
    bool entered{}, released{};
    Status result{Status::system_error};
    unsigned* cleanup_released{};
    Actor(HANDLE start_gate, Event* signal, Cancellation* token) : start(start_gate), event(signal), cancel(token) {}
    ~Actor() {
        (void)::SetEvent(start); const auto joined = worker.join();
        if (cleanup_released && joined == Status::ok && entered && released && result == Status::ok)
            ++*cleanup_released;
    }
    static void run(void* context) {
        auto& self = *static_cast<Actor*>(context);
        self.entered = true; (void)::SetEvent(self.arrived.get());
        if (::WaitForSingleObject(self.start, 2000) != WAIT_OBJECT_0) return;
        self.released = true;
        if (self.event) self.result = self.event->signal();
        else { self.cancel->request(); self.result = Status::ok; }
    }
    void launch() { require(worker.start(run, this)); }
    void join() { require(worker.join()); check(entered && released); require(result); }
};
struct Resources { DWORD handles{}, threads{}; };
Resources resources() {
    Resources result;
    {
        const auto raw = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        check(raw != INVALID_HANDLE_VALUE); Handle snapshot(raw);
        THREADENTRY32 entry{}; entry.dwSize = sizeof(entry);
        check(::Thread32First(snapshot.get(), &entry) != 0);
        do { if (entry.th32OwnerProcessID == ::GetCurrentProcessId()) ++result.threads; }
        while (::Thread32Next(snapshot.get(), &entry));
        check(::GetLastError() == ERROR_NO_MORE_FILES);
    }
    check(::GetProcessHandleCount(::GetCurrentProcess(), &result.handles) != 0);
    return result;
}
void same(Resources before) {
    const auto after = resources(); check(before.handles == after.handles && before.threads == after.threads);
}
void warm() { Thread thread; require(thread.start([](void*) {}, nullptr)); require(thread.join()); }
void cancel_during() {
    Observation observed; Cancellation token; require(token.initialize());
    Waiter waiter(observed, token); waiter.start(); observed.await_calls(1);
    const auto start = now(); token.request(); waiter.join(); const auto elapsed = now() - start;
    require(waiter.result, Status::cancelled); observed.settled(); check(elapsed < 1000000000ULL);
    std::printf("CANCEL elapsed_ns=%llu calls=%u inflight=0\n", static_cast<unsigned long long>(elapsed), observed.data.calls.load());
}
void signal_during() {
    Observation observed; Cancellation token; require(token.initialize());
    Waiter waiter(observed, token); int publication{}; waiter.publication = &publication;
    waiter.start(); observed.await_calls(1);
    publication = 42; const auto start = now(); require(waiter.event.signal()); waiter.join();
    require(waiter.result); check(waiter.value == 42 && now() - start < 1000000000ULL); observed.settled();
    require(waiter.event.wait({}, token), Status::timed_out);
    std::puts("SIGNAL publication=42 inflight=0");
}
void multiple_waits() {
    warm(); const auto before = resources(); std::uint64_t elapsed{};
    {
        Observation observed; Cancellation token; require(token.initialize());
        std::array<std::unique_ptr<Waiter>, 8> waiters;
        for (auto& waiter : waiters) { waiter = std::make_unique<Waiter>(observed, token); waiter->start(); }
        observed.await_calls(8); const auto start = now(); token.request(); token.request();
        for (auto& waiter : waiters) { waiter->join(); require(waiter->result, Status::cancelled); }
        elapsed = now() - start; check(elapsed < 1000000000ULL); observed.settled();
        check(observed.data.calls == 8);
    }
    same(before);
    std::printf("FANOUT waiters=8 elapsed_ns=%llu handles=%lu threads=%lu inflight=0\n",
                static_cast<unsigned long long>(elapsed), before.handles, before.threads);
}
struct CleanupAudit { unsigned actors_released{}; bool waiter_settled{}; };
void race_round(bool inject, CleanupAudit* audit = nullptr) {
    Observation observed(true); Cancellation token; require(token.initialize());
    Waiter waiter(observed, token); waiter.start(); observed.await_calls(1);
    Handle start = gate(); Actor signal(start.get(), &waiter.event, nullptr), cancel(start.get(), nullptr, &token);
    if (audit) {
        waiter.cleanup_settled = &audit->waiter_settled;
        signal.cleanup_released = &audit->actors_released; cancel.cleanup_released = &audit->actors_released;
    }
    signal.launch(); cancel.launch(); wait_gate(signal.arrived.get()); wait_gate(cancel.arrived.get());
    // Both actor preconditions are observed while the native waiter is active.
    if (inject) throw std::runtime_error("controlled cleanup");
    check(::SetEvent(start.get()) != 0); signal.join(); cancel.join();
    wait_gate(observed.ready.get());
    const auto released = now(); waiter.join(); check(now() - released < 1000000000ULL);
    require(waiter.result, Status::cancelled); observed.settled();
    Cancellation fresh; require(fresh.initialize()); require(waiter.event.wait({}, fresh));
    require(waiter.event.wait({}, fresh), Status::timed_out);
}
void readiness_race() {
    warm(); const auto before = resources(); const auto start = now();
    for (unsigned i = 0; i < 64; ++i) { race_round(false); same(before); }
    std::printf("RACES rounds=64 elapsed_ns=%llu handles=%lu threads=%lu held=0 inflight=0\n",
                static_cast<unsigned long long>(now() - start), before.handles, before.threads);
}
void race_cleanup() {
    warm(); const auto before = resources(); bool injected{}; CleanupAudit audit;
    try { race_round(true, &audit); }
    catch (const std::runtime_error& exception) { injected = std::string_view(exception.what()) == "controlled cleanup"; }
    check(injected && audit.actors_released == 2 && audit.waiter_settled);
    check(faults::observation == nullptr); same(before);
    std::puts("CLEANUP injected=1 actor_gates_released=1 return_gate_released=1 held=0 inflight=0");
}
void spurious_wakes() {
    Observation observed; Cancellation token; require(token.initialize());
    Waiter waiter(observed, token); faults::spurious = 128;
    waiter.start(); observed.await_calls(129);
    check(faults::spurious == 0); const auto calls = observed.data.calls.load();
    ::Sleep(40); check(observed.data.calls == calls); // Idle wait blocks; no polling turn.
    const auto start = now(); token.request(); waiter.join();
    require(waiter.result, Status::cancelled); observed.settled(); check(now() - start < 1000000000ULL);
    std::printf("SPURIOUS injected=128 idle_ms=40 calls=%u inflight=0\n", calls);
}
void wake_storm() {
    Observation observed(true); Cancellation token; require(token.initialize());
    Waiter waiter(observed, token); waiter.start(); observed.await_calls(1);
    for (unsigned i = 0; i < 2000; ++i) require(waiter.event.signal());
    wait_gate(observed.ready.get()); waiter.join(); require(waiter.result); observed.settled();
    require(waiter.event.wait({}, token), Status::timed_out);
    check(observed.data.calls == 1);
    std::puts("STORM signals=2000 consumed=1 calls=1 held=0 inflight=0");
}
void shutdown_cycles() {
    warm(); const auto before = resources(); std::uint64_t maximum{};
    for (unsigned i = 0; i < 1000; ++i) {
        const auto start = now();
        {
            Observation observed; Cancellation token; require(token.initialize());
            Waiter waiter(observed, token); waiter.start(); observed.await_calls(1);
            token.request(); waiter.join(); require(waiter.result, Status::cancelled); observed.settled();
        }
        const auto elapsed = now() - start; if (elapsed > maximum) maximum = elapsed;
        check(elapsed < 1000000000ULL); same(before);
    }
    std::printf("CYCLES count=1000 max_ns=%llu handles=%lu threads=%lu held=0 inflight=0\n",
                static_cast<unsigned long long>(maximum), before.handles, before.threads);
}
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    try {
        const std::string_view name(argv[1]);
        if (name == "cancel_during") cancel_during();
        else if (name == "signal_during") signal_during();
        else if (name == "multiple_waits") multiple_waits();
        else if (name == "readiness_race") readiness_race();
        else if (name == "race_cleanup") race_cleanup();
        else if (name == "spurious_wakes") spurious_wakes();
        else if (name == "wake_storm") wake_storm();
        else if (name == "shutdown_cycles") shutdown_cycles();
        else return 2;
        std::printf("PASS %s\n", argv[1]); return 0;
    } catch (const std::exception& exception) {
        std::fprintf(stderr, "FAIL %s: %s\n", argv[1], exception.what()); return 1;
    }
}
