// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "contract_cases.hpp"
#include <atomic>
#include <chrono>
#include <cerrno>
#include <csignal>
#include <fcntl.h>
#include <iostream>
#include <poll.h>
#include <pthread.h>
#include <sys/eventfd.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace wgc;
using namespace wgc::platform;
using namespace wgc::test;
std::atomic<int> fail_eventfd{0}, fail_thread{0}, polls{0}, interruptions{0};
std::atomic<bool> inject_eintr{false};
Deadline later(std::uint64_t ns = 2000000000ULL) {
    Clock clock;
    expect(clock.initialize(), Status::ok, "clock initialization");
    Deadline result;
    expect(clock.now(result), Status::ok, "clock read");
    result.nanoseconds += ns;
    return result;
}
void await_poll(int previous) {
    const auto end = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (polls.load() <= previous && std::chrono::steady_clock::now() < end) std::this_thread::yield();
    require(polls.load() > previous, "wait reached native poll");
}
struct Waiter {
    Cancellation cancel;
    Event event;
    Status result{Status::system_error};
    Thread worker;
    Waiter() {
        expect(cancel.initialize(), Status::ok, "cancel initialization");
        expect(event.initialize(), Status::ok, "event initialization");
    }
    ~Waiter() { cancel.request(); (void)worker.join(); }
    void start() {
        const int before = polls.load();
        expect(worker.start([](void* context) {
            auto& self = *static_cast<Waiter*>(context);
            self.result = self.event.wait(later(), self.cancel);
        }, this), Status::ok, "start waiter");
        await_poll(before);
    }
    void join(Status expected) {
        expect(worker.join(), Status::ok, "worker join");
        expect(result, expected, "wait result");
    }
};
bool run_native(std::string_view name) {
    if (name == "cancel-during-wait") {
        Waiter waiter; waiter.start(); waiter.cancel.request(); waiter.join(Status::cancelled);
    } else if (name == "signal-during-wait") {
        Waiter waiter; waiter.start(); expect(waiter.event.signal(), Status::ok, "signal"); waiter.join(Status::ok);
    } else if (name == "cancel-multiple-waits") {
        Cancellation cancel;
        expect(cancel.initialize(), Status::ok, "cancel");
        Event first, second;
        expect(first.initialize(), Status::ok, "first"); expect(second.initialize(), Status::ok, "second");
        Status results[2]{};
        struct Context { Cancellation* cancel; Event* event; Status* result; } contexts[2]{
            {&cancel, &first, &results[0]}, {&cancel, &second, &results[1]}};
        Thread workers[2];
        // A guard cancels all waits before Thread destructors on assertion failure.
        struct CancelOnExit { Cancellation& value; ~CancelOnExit() { value.request(); } } guard{cancel};
        const int previous = polls.load();
        for (int i = 0; i < 2; ++i) expect(workers[i].start([](void* data) {
            auto& context = *static_cast<Context*>(data);
            *context.result = context.event->wait(later(), *context.cancel);
        }, &contexts[i]), Status::ok, "start");
        await_poll(previous + 1);
        cancel.request();
        for (int i = 0; i < 2; ++i) { expect(workers[i].join(), Status::ok, "join"); expect(results[i], Status::cancelled, "broadcast cancel"); }
    } else if (name == "interrupted-wait") {
        Waiter waiter;
        const auto deadline = later(30000000);
        inject_eintr = true;
        const int before = interruptions.load();
        expect(waiter.event.wait(deadline, waiter.cancel), Status::timed_out, "EINTR retry deadline");
        inject_eintr = false;
        require(interruptions.load() > before, "interruption injected at native boundary");
        Clock clock; Deadline now;
        expect(clock.initialize(), Status::ok, "clock"); expect(clock.now(now), Status::ok, "now");
        require(now.nanoseconds >= deadline.nanoseconds, "no early timeout");
    } else if (name == "descriptor-zero-reuse") {
        const int saved = ::fcntl(STDIN_FILENO, F_DUPFD_CLOEXEC, 3);
        require(saved >= 0, "save stdin");
        struct Restore { int fd; ~Restore() { (void)::dup2(fd, STDIN_FILENO); (void)::close(fd); } } restore{saved};
        (void)::close(STDIN_FILENO);
        Cancellation cancel;
        expect(cancel.initialize(), Status::ok, "descriptor zero initialized");
        const int descriptor_flags = ::fcntl(0, F_GETFD);
        const int status_flags = ::fcntl(0, F_GETFL);
        require(descriptor_flags >= 0 && (descriptor_flags & FD_CLOEXEC) != 0, "zero close-on-exec");
        require(status_flags >= 0 && (status_flags & O_NONBLOCK) != 0, "zero nonblocking");
        Event event; expect(event.initialize(), Status::ok, "event");
        cancel.request(); expect(event.wait({}, cancel), Status::cancelled, "zero wakes");
        Cancellation moved(std::move(cancel));
        moved = Cancellation{};
        require(::fcntl(0, F_GETFD) == -1 && errno == EBADF, "zero closed once");
        const int reused = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
        require(reused == 0, "descriptor zero reused");
        cancel = Cancellation{};
        require(::fcntl(reused, F_GETFD) >= 0, "moved-from owner preserves reused descriptor");
        (void)::close(reused);
    } else if (name == "partial-startup") {
        Event event;
        fail_eventfd = EMFILE;
        expect(event.initialize(), Status::exhausted, "eventfd failure translated");
        expect(event.signal(), Status::closed, "failed event remains empty");
        expect(event.initialize(), Status::ok, "event retry");
        Cancellation cancel;
        fail_eventfd = EACCES;
        expect(cancel.initialize(), Status::denied, "permission translated");
        require(!cancel.requested(), "failed cancellation empty"); cancel.request();
        expect(cancel.initialize(), Status::ok, "cancel retry");
        Thread thread;
        fail_thread = EAGAIN;
        expect(thread.start([](void*) {}, nullptr), Status::exhausted, "pthread failure translated");
        expect(thread.join(), Status::ok, "failed startup cleanup");
        expect(thread.start([](void*) {}, nullptr), Status::ok, "thread retry");
        expect(thread.join(), Status::ok, "thread joined");
    } else if (name == "move-assignment") {
        int calls = 0;
        Thread first, second;
        expect(first.start([](void* value) { ++*static_cast<int*>(value); }, &calls), Status::ok, "first worker");
        expect(second.start([](void*) {}, nullptr), Status::ok, "second worker");
        first = std::move(second);
        require(calls == 1, "move assignment joined old worker");
        expect(first.join(), Status::ok, "moved worker joined");
        Waiter waiter;
        for (int i = 0; i < 100; ++i) expect(waiter.event.signal(), Status::ok, "repeat signal");
        expect(waiter.event.wait({}, waiter.cancel), Status::ok, "coalesced wake");
        expect(waiter.event.wait({}, waiter.cancel), Status::timed_out, "coalesced once");
    } else return false;
    return true;
}
}
extern "C" int __real_eventfd(unsigned int, int);
extern "C" int __wrap_eventfd(unsigned int value, int flags) {
    if (const int failure = fail_eventfd.exchange(0)) { errno = failure; return -1; }
    return __real_eventfd(value, flags);
}
extern "C" int __real_pthread_create(pthread_t*, const pthread_attr_t*, void* (*)(void*), void*);
extern "C" int __wrap_pthread_create(pthread_t* thread, const pthread_attr_t* attributes, void* (*entry)(void*), void* context) {
    if (const int failure = fail_thread.exchange(0)) return failure;
    return __real_pthread_create(thread, attributes, entry, context);
}
extern "C" int __real_poll(pollfd*, nfds_t, int);
extern "C" int __wrap_poll(pollfd* descriptors, nfds_t count, int timeout) {
    ++polls;
    if (inject_eintr.load()) { ++interruptions; std::this_thread::sleep_for(std::chrono::milliseconds(1)); errno = EINTR; return -1; }
    return __real_poll(descriptors, count, timeout);
}
int main(int argc, char** argv) {
    try {
        require(argc == 2, "one case required");
        const std::string_view name(argv[1]);
        require(run_shared_case(name) || run_native(name), "known native case");
        std::cout << "PASS " << name << '\n';
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
