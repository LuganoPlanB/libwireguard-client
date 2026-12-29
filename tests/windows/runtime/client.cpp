// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "platform/windows/native.hpp"
#include "contract_cases.hpp"
#ifdef WGC_RUNTIME_FAULT_CLIENT
#include "faults.hpp"
#endif
#include <atomic>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <source_location>
#include <string>
#include <string_view>

using namespace wgc;
using namespace wgc::platform;
using namespace wgc::platform::windows_detail;
namespace {
void check(bool value, const std::source_location& location = std::source_location::current()) {
    if (!value) throw std::runtime_error("runtime assertion at line " + std::to_string(location.line()));
}
void require(Status actual, Status expected = Status::ok,
             const std::source_location& location = std::source_location::current()) {
    if (actual != expected) throw std::runtime_error("status at line " + std::to_string(location.line()) +
        ": actual=" + std::to_string(static_cast<int>(actual)) + " expected=" + std::to_string(static_cast<int>(expected)));
}
Deadline now() { Deadline out; require(monotonic(out)); return out; }
void increment(void* context) { ++*static_cast<int*>(context); }
void throwing(void*) { throw std::runtime_error("synthetic worker exception"); }
void conversion() {
    constexpr std::uint64_t epoch = 116444736000000000ULL;
    for (const auto sample : {0ULL, epoch - 10000001ULL, epoch - 1ULL, epoch,
                              epoch + 12345678ULL, UINT64_MAX}) {
        const auto value = unix_time(sample);
        check(value.nanoseconds < 1000000000U && value.nanoseconds % 100U == 0);
    }
    check(unix_time(epoch).seconds == 0 && unix_time(epoch).nanoseconds == 0);
    check(unix_time(epoch - 1).seconds == -1 && unix_time(epoch - 1).nanoseconds == 999999900);
    check(unix_time(0).seconds == -11644473600LL);
    check(unix_time(epoch + 12345678).seconds == 1 && unix_time(epoch + 12345678).nanoseconds == 234567800);
    check(counter_nanoseconds(1, 3) == 333333333);
    check(counter_nanoseconds(3, 3) == 1000000000);
    check(counter_nanoseconds(UINT64_MAX, UINT64_MAX) == 1000000000);
    check(counter_nanoseconds(UINT64_MAX - 1, UINT64_MAX) == 999999999);
    check(counter_nanoseconds(UINT64_MAX, 1) == UINT64_MAX);
    check(counter_nanoseconds(18446744073ULL, 1) == 18446744073000000000ULL);
    check(counter_nanoseconds(UINT64_MAX, 0) == UINT64_MAX);
}
void clocks() {
    Clock first;
    Deadline sample{123};
    require(first.now(sample), Status::closed); check(sample.nanoseconds == 0);
    require(first.initialize()); require(first.initialize(), Status::invalid_argument);
    require(first.now(sample));
    Clock second; require(second.initialize());
    Deadline later; require(second.now(later)); check(later.nanoseconds >= sample.nanoseconds);
    Clock moved(std::move(first)); require(first.now(later), Status::closed);
    require(moved.now(later)); check(later.nanoseconds >= sample.nanoseconds);
    second = std::move(moved); require(moved.now(later), Status::closed);
    WallTime wall; require(wall_time(wall));
    check(wall.seconds > 1577836800 && wall.nanoseconds < 1000000000U);
    ::Sleep(20); require(second.now(later)); check(later.nanoseconds >= sample.nanoseconds + 10000000);
}
void rounding() {
    check(wait_milliseconds({0}, {0}) == 0);
    check(wait_milliseconds({1}, {0}) == 1);
    check(wait_milliseconds({1000000}, {0}) == 1);
    check(wait_milliseconds({1000001}, {0}) == 2);
    check(wait_milliseconds({UINT64_MAX}, {0}) == INFINITE - 1);
    check(wait_milliseconds({5}, {6}) == 0);
    const auto start = now(); const Deadline deadline{start.nanoseconds + 10000000};
    DWORD duration{}; require(timeout(deadline, duration)); check(duration > 0 && duration <= 10);
    ::Sleep(25); require(timeout(deadline, duration)); check(duration == 0);
    // Use the original absolute deadline after every bounded, rounded sleep.
    const Deadline end{now().nanoseconds + 2000001};
    do { require(timeout(end, duration)); if (duration) ::Sleep(duration); } while (duration);
    check(now().nanoseconds >= end.nanoseconds);
}
void threads() {
    int count{};
    Thread first; require(first.join()); require(first.start(nullptr, nullptr), Status::invalid_argument);
    require(first.start(increment, &count));
    require(first.start(increment, &count), Status::invalid_argument);
    Thread moved(std::move(first)); require(first.join()); require(moved.join()); check(count == 1);
    require(moved.join()); require(moved.start(increment, &count));
    int independent{};
    Thread destination; require(destination.start(increment, &independent));
    destination = std::move(moved); require(destination.join()); check(count == 2 && independent == 1);
    { Thread destructor; require(destructor.start(increment, &count)); }
    check(count == 3);
}
void exceptions() {
    Thread worker; require(worker.start(throwing, nullptr));
    require(worker.join(), Status::system_error); require(worker.join());
    int count{}; require(worker.start(increment, &count)); require(worker.join()); check(count == 1);
}
struct SelfJoin {
    Thread worker;
    Handle gate{::CreateEventW(nullptr, TRUE, FALSE, nullptr)};
    Status result{Status::system_error};
    bool entered{};
    ~SelfJoin() { (void)::SetEvent(gate.get()); (void)worker.join(); }
    static void run(void* context) {
        auto& self = *static_cast<SelfJoin*>(context);
        if (::WaitForSingleObject(self.gate.get(), 2000) != WAIT_OBJECT_0) return;
        self.entered = true;
        self.result = self.worker.join();
    }
};
void self_join() {
    SelfJoin held; check(held.gate.get() != nullptr);
    require(held.worker.start(SelfJoin::run, &held));
    check(::SetEvent(held.gate.get()) != 0);
    require(held.worker.join()); check(held.entered); require(held.result, Status::invalid_argument);
    std::puts("CONTROL gate_released=1 inflight=0");
}
struct Contender { Mutex* mutex; Status result{}; int* published; int observed{};
    static void run(void* context) {
        auto& self = *static_cast<Contender*>(context);
        self.result = self.mutex->try_lock();
        if (self.result == Status::ok) self.mutex->unlock();
    }
    static void acquire(void* context) {
        auto& self = *static_cast<Contender*>(context); Lock lock;
        self.result = Lock::acquire(*self.mutex, lock);
        if (self.result == Status::ok) self.observed = *self.published;
    }
};
void mutexes() {
    Mutex mutex; require(mutex.lock(), Status::closed); require(mutex.try_lock(), Status::closed);
    require(mutex.initialize()); require(mutex.initialize(), Status::invalid_argument);
    int published{}; Contender state{&mutex, {}, &published};
    {
        Lock held; require(Lock::acquire(mutex, held));
        require(mutex.lock(), Status::invalid_argument); require(mutex.try_lock(), Status::exhausted);
        Lock another; require(Lock::try_acquire(mutex, another), Status::exhausted);
        require(Lock::acquire(mutex, held), Status::invalid_argument);
        Thread worker; require(worker.start(Contender::run, &state)); require(worker.join());
        require(state.result, Status::exhausted);
        Lock moved(std::move(held)); Lock assigned; assigned = std::move(moved);
        published = 42;
    }
    { Thread worker; require(worker.start(Contender::acquire, &state)); require(worker.join()); }
    require(state.result); check(state.observed == 42);
    Mutex moved(std::move(mutex)); require(mutex.lock(), Status::closed);
    Mutex assigned; require(assigned.initialize()); assigned = std::move(moved);
    require(moved.try_lock(), Status::closed);
    Lock held; require(Lock::try_acquire(assigned, held));
}
void teardown() {
    // Warm up CRT thread bookkeeping before requiring an exact handle baseline.
    int count{}; { Thread worker; require(worker.start(increment, &count)); require(worker.join()); }
    DWORD before{}, after{}; check(::GetProcessHandleCount(::GetCurrentProcess(), &before) != 0);
    for (int i = 0; i < 500; ++i) {
        Clock clock; require(clock.initialize());
        Mutex mutex; require(mutex.initialize()); { Lock lock; require(Lock::acquire(mutex, lock)); }
        Thread worker; require(worker.start(increment, &count)); require(worker.join()); require(worker.join());
    }
    check(::GetProcessHandleCount(::GetCurrentProcess(), &after) != 0);
    check(before == after && count == 501);
    std::printf("HANDLES before=%lu after=%lu cycles=500 inflight=0\n", before, after);
}
void event_lifetime() {
    Cancellation cancel; cancel.request(); check(!cancel.requested());
    Event event; require(event.signal(), Status::closed); require(event.wait({}, cancel), Status::closed);
    require(event.initialize()); require(event.initialize(), Status::invalid_argument);
    require(event.wait({}, cancel), Status::invalid_argument);
    require(cancel.initialize()); require(cancel.initialize(), Status::invalid_argument);
    require(event.signal()); Event moved(std::move(event));
    require(event.signal(), Status::closed); require(moved.wait({}, cancel));
    require(moved.wait({}, cancel), Status::timed_out);
    Event assigned; require(assigned.initialize()); assigned = std::move(moved);
    require(moved.signal(), Status::closed); require(assigned.signal());
    cancel.request(); cancel.request();
    Cancellation transferred(std::move(cancel)); check(!cancel.requested() && transferred.requested());
    require(assigned.wait({}, transferred), Status::cancelled);
    Cancellation replacement; require(replacement.initialize()); replacement = std::move(transferred);
    check(replacement.requested() && !transferred.requested());
    Cancellation fresh; require(fresh.initialize()); require(assigned.wait({}, fresh));
    require(assigned.wait({}, fresh), Status::timed_out);
}
void event_deadlines() {
    Event event; Cancellation cancel; require(event.initialize()); require(cancel.initialize());
    for (const auto delay : {1ULL, 1000001ULL, 18000000ULL}) {
        const Deadline deadline{now().nanoseconds + delay};
        require(event.wait(deadline, cancel), Status::timed_out);
        const auto finish = now(); check(finish.nanoseconds >= deadline.nanoseconds);
        check(finish.nanoseconds - deadline.nanoseconds < 1000000000ULL);
        std::printf("DEADLINE delay_ns=%llu lateness_ns=%llu\n", delay,
                    static_cast<unsigned long long>(finish.nanoseconds - deadline.nanoseconds));
    }
    const Deadline expired{now().nanoseconds}; ::Sleep(20);
    require(event.signal()); require(event.wait(expired, cancel));
    require(event.wait(expired, cancel), Status::timed_out);
}
#ifdef WGC_RUNTIME_FAULT_CLIENT
void clock_faults() {
    Clock clock;
    faults::frequency = true; require(clock.initialize(), Status::system_error);
    faults::counter = true; require(clock.initialize(), Status::system_error);
    require(clock.initialize()); Deadline value{42};
    faults::counter = true; require(clock.now(value), Status::system_error); check(value.nanoseconds == 0);
    DWORD duration{42}; faults::frequency = true;
    require(timeout({UINT64_MAX}, duration), Status::system_error); check(duration == 0);
    require(clock.now(value));
}
void allocation_faults() {
    Clock clock; faults::allocation = true; require(clock.initialize(), Status::exhausted); require(clock.initialize());
    Mutex mutex; faults::allocation = true; require(mutex.initialize(), Status::exhausted); require(mutex.initialize());
    Thread worker; int count{};
    faults::allocation = true; require(worker.start(increment, &count), Status::exhausted);
    require(worker.join()); require(worker.start(increment, &count)); require(worker.join()); check(count == 1);
    Event event; faults::allocation = true; require(event.initialize(), Status::exhausted); require(event.initialize());
    Cancellation cancel; faults::allocation = true; require(cancel.initialize(), Status::exhausted); require(cancel.initialize());
}
void thread_faults() {
    Thread worker; int count{};
    faults::thread = true; require(worker.start(increment, &count), Status::exhausted);
    require(worker.join()); require(worker.start(increment, &count));
    faults::join_error = ERROR_ACCESS_DENIED; require(worker.join(), Status::denied);
    require(worker.join()); check(count == 1); require(worker.join());
}
void event_faults() {
    DWORD before{}, after{}; check(::GetProcessHandleCount(::GetCurrentProcess(), &before) != 0);
    {
        Event event; Cancellation cancel;
        faults::event_error = ERROR_NOT_ENOUGH_MEMORY; require(event.initialize(), Status::exhausted);
        faults::event_error = ERROR_ACCESS_DENIED; require(cancel.initialize(), Status::denied);
        require(event.initialize()); require(cancel.initialize());
        faults::signal_error = ERROR_ACCESS_DENIED; require(event.signal(), Status::denied);
        // Even a failed native wake retains the pending bit for the next caller.
        require(event.wait({}, cancel));
        faults::join_error = ERROR_INVALID_HANDLE; require(event.wait({}, cancel), Status::system_error);
        faults::counter = true; require(event.wait({UINT64_MAX}, cancel), Status::system_error);
        faults::multi_error = ERROR_ACCESS_DENIED; require(event.wait({UINT64_MAX}, cancel), Status::denied);
        faults::signal_error = ERROR_INVALID_HANDLE; cancel.request(); check(cancel.requested());
        require(event.wait({}, cancel), Status::cancelled);
    }
    check(::GetProcessHandleCount(::GetCurrentProcess(), &after) != 0); check(before == after);
}
#endif
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    try {
        const std::string_view name(argv[1]);
        if (name == "conversion") conversion();
        else if (name == "clocks") clocks();
        else if (name == "rounding") rounding();
        else if (name == "threads") threads();
        else if (name == "exceptions") exceptions();
        else if (name == "self_join") self_join();
        else if (name == "mutexes") mutexes();
        else if (name == "teardown") teardown();
        else if (name == "event_lifetime") event_lifetime();
        else if (name == "event_deadlines") event_deadlines();
#ifdef WGC_RUNTIME_FAULT_CLIENT
        else if (name == "clock_faults") clock_faults();
        else if (name == "allocation_faults") allocation_faults();
        else if (name == "thread_faults") thread_faults();
        else if (name == "event_faults") event_faults();
#endif
        else if (wgc::test::run_shared_case(name)) {}
        else return 2;
        std::printf("PASS %s\n", argv[1]); return 0;
    } catch (const std::exception& exception) {
        std::fprintf(stderr, "FAIL %s: %s\n", argv[1], exception.what()); return 1;
    }
}
