// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "contract_cases.hpp"
#include <array>
#include <type_traits>
#include <vector>

namespace wgc::test {
using namespace platform;
static_assert(!std::is_copy_constructible_v<Clock> && std::is_nothrow_move_constructible_v<Clock>);
static_assert(!std::is_copy_constructible_v<Thread> && std::is_nothrow_move_constructible_v<Thread>);
static_assert(!std::is_copy_constructible_v<Mutex> && std::is_nothrow_move_constructible_v<Mutex>);
static_assert(!std::is_copy_constructible_v<Lock> && std::is_nothrow_move_constructible_v<Lock>);
static_assert(!std::is_copy_constructible_v<Event> && std::is_nothrow_move_constructible_v<Event>);
static_assert(!std::is_copy_constructible_v<Cancellation> && std::is_nothrow_move_constructible_v<Cancellation>);
static_assert(!std::is_copy_constructible_v<Udp> && std::is_nothrow_move_constructible_v<Udp>);

bool run_shared_case(std::string_view name) {
    if (name == "clock-owner") {
        Clock clock;
        Deadline before{42}, after{};
        expect(clock.now(before), Status::closed, "empty clock");
        require(before.nanoseconds == 0, "failed clock clears output");
        expect(clock.initialize(), Status::ok, "clock init");
        expect(clock.initialize(), Status::invalid_argument, "double clock init");
        expect(clock.now(before), Status::ok, "first clock read");
        Clock moved(std::move(clock));
        expect(moved.now(after), Status::ok, "moved clock");
        require(after.nanoseconds >= before.nanoseconds, "monotonic domain");
        expect(clock.now(before), Status::closed, "moved-from clock");
        WallTime wall;
        expect(wall_time(wall), Status::ok, "wall clock");
        require(wall.nanoseconds < 1000000000, "normalized wall clock");
    } else if (name == "thread-join") {
        int calls = 0;
        Thread worker;
        expect(worker.join(), Status::ok, "empty join");
        expect(worker.start(nullptr, nullptr), Status::invalid_argument, "null entry");
        expect(worker.start([](void* context) { ++*static_cast<int*>(context); }, &calls), Status::ok, "start");
        expect(worker.start([](void*) {}, nullptr), Status::invalid_argument, "double start");
        Thread moved(std::move(worker));
        expect(worker.join(), Status::ok, "moved-from join");
        expect(moved.join(), Status::ok, "join");
        require(calls == 1, "entry executed exactly once");
        expect(moved.join(), Status::ok, "repeat join");
        expect(moved.start([](void*) { throw std::runtime_error("synthetic"); }, nullptr), Status::ok, "throwing start");
        expect(moved.join(), Status::system_error, "entry exception contained");
        expect(moved.join(), Status::ok, "failed entry joined and cleared");
    } else if (name == "scoped-lock") {
        Mutex mutex;
        Lock first;
        expect(Lock::acquire(mutex, first), Status::closed, "empty mutex");
        expect(Lock::try_acquire(mutex, first), Status::closed, "empty try mutex");
        expect(mutex.initialize(), Status::ok, "mutex init");
        {
            Lock held;
            expect(Lock::acquire(mutex, held), Status::ok, "acquire");
            expect(Lock::acquire(mutex, held), Status::invalid_argument, "occupied guard");
            expect(Lock::try_acquire(mutex, held), Status::invalid_argument, "occupied try guard");
            expect(mutex.try_lock(), Status::exhausted, "nonwaiting busy mutex");
            expect(mutex.lock(), Status::invalid_argument, "nonrecursive mutex");
            Lock moved(std::move(held));
        }
        expect(Lock::try_acquire(mutex, first), Status::ok, "scope unlocked try acquisition");
    } else if (name == "wake-before-wait") {
        Clock clock;
        Cancellation cancel;
        Event event;
        expect(event.signal(), Status::closed, "empty signal");
        expect(event.wait({}, cancel), Status::closed, "empty event wait");
        expect(clock.initialize(), Status::ok, "clock init");
        expect(event.initialize(), Status::ok, "event init");
        expect(event.wait({}, cancel), Status::invalid_argument, "uninitialized cancellation argument");
        expect(cancel.initialize(), Status::ok, "cancel init");
        expect(event.signal(), Status::ok, "signal before wait");
        expect(event.signal(), Status::ok, "coalesce signal");
        Event moved(std::move(event));
        expect(event.signal(), Status::closed, "moved-from event");
        Deadline now;
        expect(clock.now(now), Status::ok, "clock read");
        expect(moved.wait(now, cancel), Status::ok, "signal wins over expiry");
        expect(moved.wait(now, cancel), Status::timed_out, "coalesced signal consumed once");
    } else if (name == "cancel-before-wait") {
        Cancellation cancel;
        Event event;
        expect(cancel.initialize(), Status::ok, "cancel init");
        expect(event.initialize(), Status::ok, "event init");
        cancel.request(); cancel.request();
        expect(event.signal(), Status::ok, "signal");
        require(cancel.requested(), "sticky cancellation");
        expect(event.wait({}, cancel), Status::cancelled, "cancel priority over signal/expiry");
        Cancellation moved(std::move(cancel));
        require(moved.requested() && !cancel.requested(), "moved cancellation");
#ifndef WGC_RUNTIME_PRIMITIVES_ONLY
    } else if (name == "udp-invalid-lengths") {
        Udp udp;
        Cancellation cancel;
        std::array<std::byte, 2> bytes{};
        std::size_t count = 99;
        std::uint16_t port = 99;
        expect(udp.local_port(port), Status::closed, "empty UDP port");
        require(port == 0, "empty UDP port reset");
        expect(udp.send(bytes), Status::closed, "empty UDP send");
        expect(udp.receive(bytes, count, {}, cancel), Status::closed, "empty UDP receive");
        require(count == 0, "failed receive count");
        auto invalid = peer(); invalid.port = 0;
        expect(udp.open(invalid), Status::invalid_argument, "zero peer port");
        invalid = peer(); invalid.address.octets[9] = std::byte{1};
        expect(udp.open(invalid), Status::invalid_argument, "IPv4 tail");
        expect(udp.open(peer()), Status::ok, "UDP open");
        expect(udp.local_port(port), Status::ok, "UDP ephemeral port");
        require(port != 0, "opened UDP has local port");
        expect(udp.open(peer()), Status::invalid_argument, "no rebind");
        expect(udp.send({}), Status::invalid_argument, "empty datagram");
        std::vector<std::byte> oversized(maximum_datagram + 1);
        expect(udp.send(oversized), Status::invalid_argument, "oversize datagram");
        expect(cancel.initialize(), Status::ok, "cancel init");
        expect(udp.receive({}, count, {}, cancel), Status::invalid_argument, "empty receive buffer");
        Udp moved(std::move(udp));
        expect(udp.send(bytes), Status::closed, "moved-from UDP");
        moved.close(); moved.close();
        expect(moved.send(bytes), Status::closed, "closed UDP");
#endif
    } else return false;
    return true;
}
} // namespace wgc::test
