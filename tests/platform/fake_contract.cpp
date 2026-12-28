// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "contract_cases.hpp"
#include "fake_control.hpp"
#include "network_guard.hpp"
#include <array>
#include <atomic>
#include <iostream>
#include <vector>

namespace {
using namespace wgc;
using namespace wgc::platform;
using namespace wgc::test;
struct Waiting {
    Cancellation cancel;
    Event event;
    Udp udp;
    Status result{Status::system_error};
    std::array<std::byte, 8> bytes{};
    std::size_t count{};
    Thread thread;
    Waiting() {
        expect(cancel.initialize(), Status::ok, "cancel init");
        expect(event.initialize(), Status::ok, "event init");
        expect(udp.open(peer()), Status::ok, "UDP init");
    }
    ~Waiting() { cancel.request(); (void)thread.join(); }
    void start(bool receive = false) {
        expect(thread.start(receive ? +[](void* context) {
            auto& self = *static_cast<Waiting*>(context);
            self.result = self.udp.receive(self.bytes, self.count, {100}, self.cancel);
        } : +[](void* context) {
            auto& self = *static_cast<Waiting*>(context);
            self.result = self.event.wait({100}, self.cancel);
        }, this), Status::ok, "start waiter");
        require(await_waiters(1), "waiter registered before injection");
    }
    void joined(Status expected) {
        expect(thread.join(), Status::ok, "waiter joined");
        expect(result, expected, "wait result");
        require(waiters() == 0, "no held waits after join");
    }
};

bool run_fake_case(std::string_view name) {
    if (name == "virtual-clock") {
        Clock clock;
        expect(clock.initialize(), Status::ok, "clock init");
        advance_to(1234);
        set_wall_time({1, 999});
        Deadline now;
        WallTime wall;
        expect(clock.now(now), Status::ok, "monotonic read");
        expect(wall_time(wall), Status::ok, "wall read");
        require(now.nanoseconds == 1234 && wall.seconds == 1 && wall.nanoseconds == 999,
                "independent wall and monotonic domains");
    } else if (name == "signal-during-wait") {
        Waiting wait;
        wait.start();
        expect(wait.event.signal(), Status::ok, "wake registered waiter");
        wait.joined(Status::ok);
    } else if (name == "cancel-during-event" || name == "cancel-during-udp") {
        Waiting wait;
        wait.start(name == "cancel-during-udp");
        wait.cancel.request(); wait.cancel.request();
        wait.joined(Status::cancelled);
    } else if (name == "cancel-multiple-waits") {
        Cancellation cancel;
        Event event;
        Udp udp;
        Thread first, second;
        Status first_result{Status::system_error}, second_result{Status::system_error};
        expect(cancel.initialize(), Status::ok, "shared cancellation init");
        expect(event.initialize(), Status::ok, "event init");
        expect(udp.open(peer()), Status::ok, "UDP init");
        struct Cleanup {
            Cancellation& cancel; Thread& first; Thread& second;
            ~Cleanup() { cancel.request(); (void)first.join(); (void)second.join(); }
        };
        struct Context {
            Cancellation* cancel; Event* event; Udp* udp; Status* first; Status* second;
        } context{&cancel, &event, &udp, &first_result, &second_result};
        Cleanup cleanup{cancel, first, second};
        expect(first.start([](void* value) {
            auto& ctx = *static_cast<Context*>(value);
            *ctx.first = ctx.event->wait({100}, *ctx.cancel);
        }, &context), Status::ok, "first waiter start");
        expect(second.start([](void* value) {
            auto& ctx = *static_cast<Context*>(value);
            std::array<std::byte, 8> bytes{};
            std::size_t count{};
            *ctx.second = ctx.udp->receive(bytes, count, {100}, *ctx.cancel);
        }, &context), Status::ok, "second waiter start");
        require(await_waiters(2), "both associated waits registered");
        cancel.request();
        expect(first.join(), Status::ok, "first waiter join");
        expect(second.join(), Status::ok, "second waiter join");
        expect(first_result, Status::cancelled, "event cancelled");
        expect(second_result, Status::cancelled, "UDP cancelled");
        require(waiters() == 0, "all associated waits released");
    } else if (name == "deadline-expiry") {
        Waiting wait;
        wait.start();
        advance_to(99);
        require(waiters() == 1, "no early timeout at deadline minus one");
        advance_to(100);
        wait.joined(Status::timed_out);
    } else if (name == "mutex-contention") {
        Mutex mutex;
        std::atomic<bool> acquired{};
        struct Context { Mutex* mutex; std::atomic<bool>* acquired; } context{&mutex, &acquired};
        Thread worker;
        expect(mutex.initialize(), Status::ok, "mutex init");
        bool registered{}, excluded{};
        {
            Lock held;
            expect(Lock::acquire(mutex, held), Status::ok, "main holds lock");
            expect(worker.start([](void* value) {
                auto& ctx = *static_cast<Context*>(value);
                Lock lock;
                if (Lock::acquire(*ctx.mutex, lock) == Status::ok) ctx.acquired->store(true);
            }, &context), Status::ok, "start contender");
            registered = await_waiters(1);
            excluded = !acquired.load();
        } // release on every path before joining
        expect(worker.join(), Status::ok, "contender joined");
        require(registered && excluded && acquired.load(), "held lock excludes until scope exit");
    } else if (name == "scripted-datagrams") {
        Udp udp;
        Cancellation cancel;
        expect(udp.open(peer()), Status::ok, "UDP open");
        expect(cancel.initialize(), Status::ok, "cancel init");
        std::array<std::byte, 3> input{std::byte{1}, std::byte{2}, std::byte{3}};
        expect(udp.send(input), Status::ok, "send");
        input[0] = std::byte{9};
        auto records = sent();
        require(records.size() == 1 && records[0].peer.port == peer().port &&
                records[0].peer.address.octets == peer().address.octets &&
                records[0].bytes[0] == std::byte{1}, "send owns copy to immutable peer");
        auto other = peer(); ++other.port;
        const std::array<std::byte, 3> wrong{std::byte{4}, std::byte{5}, std::byte{6}};
        inject(udp, other, wrong); // distinguish off-peer from valid payload
        inject(udp, peer(), input);
        input[1] = std::byte{9};
        std::array<std::byte, 8> output{};
        std::size_t count{};
        expect(udp.receive(output, count, {}, cancel), Status::ok, "scripted receive");
        require(count == 3 && output[0] == std::byte{9} && output[1] == std::byte{2},
                "script owns copy and filters source");
        expect(udp.receive(output, count, {}, cancel), Status::timed_out, "script queue empty after filter");
        require(count == 0, "empty queue reports no bytes");
        for (int i = 0; i != 15; ++i) expect(udp.send(input), Status::ok, "bounded send");
        expect(udp.send(input), Status::exhausted, "script queue is bounded");
    } else if (name == "short-buffer") {
        Udp udp;
        Cancellation cancel;
        expect(udp.open(peer()), Status::ok, "UDP open");
        expect(cancel.initialize(), Status::ok, "cancel init");
        const std::array<std::byte, 4> long_packet{std::byte{1}, std::byte{2}, std::byte{3}, std::byte{4}};
        const std::array<std::byte, 1> next_packet{std::byte{7}};
        inject(udp, peer(), long_packet); inject(udp, peer(), next_packet);
        std::array<std::byte, 2> output{std::byte{9}, std::byte{9}};
        std::size_t count{};
        expect(udp.receive(output, count, {}, cancel), Status::buffer_too_small, "short receive buffer");
        require(count == 4 && output[0] == std::byte{9} && output[1] == std::byte{9},
                "required size reported without partial data");
        expect(udp.receive(output, count, {}, cancel), Status::ok, "short datagram consumed");
        require(count == 1 && output[0] == std::byte{7}, "next complete datagram");
    } else if (name == "invalid-receive-lengths") {
        Udp udp;
        Cancellation cancel;
        expect(udp.open(peer()), Status::ok, "UDP open");
        expect(cancel.initialize(), Status::ok, "cancel init");
        std::array<std::byte, 1> output{};
        std::vector<std::byte> oversized(maximum_datagram + 1);
        std::size_t count = 99;
        inject(udp, peer(), {});
        expect(udp.receive(output, count, {}, cancel), Status::invalid_datagram, "empty input datagram");
        require(count == 0, "empty error count");
        inject(udp, peer(), oversized);
        expect(udp.receive(output, count, {}, cancel), Status::invalid_datagram, "oversize input datagram");
        require(count == 0, "oversize error count");
    } else if (name == "socket-lifetimes") {
        Udp first, second;
        Cancellation cancel;
        expect(first.open(peer()), Status::ok, "first socket open");
        expect(second.open(peer()), Status::ok, "second socket open at same peer");
        expect(cancel.initialize(), Status::ok, "cancel init");
        std::array<std::byte, 1> bytes{std::byte{1}}, output{};
        std::size_t count = 99;
        inject(first, peer(), bytes);
        expect(second.receive(output, count, {}, cancel), Status::timed_out, "other socket cannot steal ingress");
        require(count == 0, "other socket empty");
        expect(first.receive(output, count, {}, cancel), Status::ok, "target socket receives");
        require(count == 1 && output[0] == std::byte{1}, "target payload");
        bytes[0] = std::byte{2};
        inject(first, peer(), bytes);
        first.close();
        bool rejected = false;
        try { inject(first, peer(), bytes); } catch (const std::logic_error&) { rejected = true; }
        require(rejected, "closed socket cannot receive injection");
        expect(first.open(peer()), Status::ok, "reopen same peer");
        expect(first.receive(output, count, {}, cancel), Status::timed_out, "old lifetime queue purged");
        bytes[0] = std::byte{3};
        inject(first, peer(), bytes);
        Udp moved(std::move(first));
        expect(moved.receive(output, count, {}, cancel), Status::ok, "move preserves this lifetime queue");
        require(count == 1 && output[0] == std::byte{3}, "moved payload");
        bytes[0] = std::byte{9};
        inject(second, peer(), bytes); // must be purged by move assignment
        second = std::move(moved);
        bytes[0] = std::byte{4};
        inject(second, peer(), bytes);
        expect(second.receive(output, count, {}, cancel), Status::ok, "injection follows moved owner");
        require(count == 1 && output[0] == std::byte{4}, "destination old queue discarded");
        expect(second.receive(output, count, {}, cancel), Status::timed_out, "new lifetime queue empty");
    } else if (name == "failed-initialization") {
        for (int failure_step = 0; failure_step <= 7; ++failure_step) {
            fail_after(failure_step);
            bool failed = false;
            {
                Clock clock;
                Cancellation cancel;
                Event event;
                Mutex mutex;
                Udp udp;
                Thread thread;
                const std::array statuses{
                    clock.initialize(), cancel.initialize(), event.initialize(),
                    mutex.initialize(), udp.open(peer()), thread.start([](void*) {}, nullptr)};
                for (auto status : statuses) {
                    require(status == Status::ok || status == Status::exhausted, "injected result");
                    failed = failed || status == Status::exhausted;
                }
                expect(thread.join(), Status::ok, "partial startup join");
                expect(udp.send({}), failure_step >= 6 ? Status::invalid_argument : Status::closed,
                       "failed open publishes no transport");
            }
            require(failed == (failure_step < 7), "every resource acquisition point injected");
            require(resources() == 0 && waiters() == 0, "reverse cleanup after partial init");
        }
        fail_after(-1);
        Udp retry;
        fail_after(1);
        expect(retry.open(peer()), Status::exhausted, "partial open failure");
        require(resources() == 0, "partial open rolled back before return");
        fail_after(-1);
        expect(retry.open(peer()), Status::ok, "failed owner can initialize again");
    } else return false;
    return true;
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc != 2) throw std::invalid_argument("one named contract case required");
        reset();
        const std::string_view name{argv[1]};
        require(run_shared_case(name) || run_fake_case(name), "unknown contract case");
        require(resources() == 0 && waiters() == 0, "all owners/waiters released");
        require(network_attempts() == 0, "direct network API attempted");
        std::cout << name << ": passed; resources=0 waiters=0 socket_api_attempts=0\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "contract failed: " << error.what() << "; resources=" << resources()
                  << " waiters=" << waiters() << " socket_api_attempts=" << network_attempts() << '\n';
        return 1;
    }
}
