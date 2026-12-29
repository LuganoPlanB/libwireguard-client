// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "boundary_control.h"
#include "internal/api_boundary.hpp"
#include "internal/api_operation.hpp"
#include "internal/runtime.hpp"
#include "../platform/network_guard.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <utility>
#if defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" void boundary_native_waiter_thread() noexcept;
#else
#include <poll.h>
#endif

namespace {
int injected_kind{};
int injected_step{};
std::atomic<int> acquired{}, destroyed{}, live{}, lifetime_failures{};
std::atomic<int> live_contexts{}, probe_flags{};
enum ProbeFlag {
    injected_while_held = 1, actor_joined = 2, waiter_joined = 4,
    actor_completed = 8, waiter_canceled_completed = 16,
    context_destroyed_after_joins = 32, cancellation_requested = 64
};
struct HeldCleanupProbe {};
struct Resource {
    Resource() { ++acquired; ++live; }
    ~Resource() noexcept { ++destroyed; --live; }
    Resource(const Resource&) = delete;
    Resource& operator=(const Resource&) = delete;
};
void raise(int kind) {
    if (kind == 1) throw std::bad_alloc{};
    if (kind == 2) throw std::runtime_error("synthetic boundary failure");
    if (kind == 3) throw 17; // catch-all must contain non-standard exceptions
}
wgc_error acquire(int kind, int step) {
    std::array<std::unique_ptr<Resource>, 3> resources;
    for (int i = 0; i < 3; ++i) {
        if (kind && step == i) {
            if (kind == 4) return WGC_DENIED;
            raise(kind);
        }
        resources[static_cast<std::size_t>(i)] = std::make_unique<Resource>();
    }
    auto moved = std::move(resources[0]);
    if (kind && step == 3) {
        if (kind == 4) return WGC_DENIED;
        raise(kind);
    }
    return WGC_OK;
}

struct Context {
    wgc::platform::Cancellation cancel;
    wgc::platform::Event wake;
    wgc::platform::Clock clock;
    std::mutex mutex;
    std::condition_variable changed;
    bool waiting{}, registered{}, entered{}, held{}, released{}, complete{};
    std::atomic<wgc_error> terminal{WGC_OK};
    std::atomic<int> active{}, callback_count{};
    std::atomic<bool> actor_complete{};
    int kind{}, step{}, worker{}, callback_result{};
    wgc::Status wait_result{wgc::Status::system_error};
    wgc::Deadline deadline{};
    Context() { ++live_contexts; }
    ~Context() noexcept {
        if (active != 0) ++lifetime_failures;
        --live_contexts;
        const auto joined = actor_joined | waiter_joined;
        if (kind == 4 && (probe_flags.load() & joined) == joined && active == 0)
            probe_flags.fetch_or(context_destroyed_after_joins);
    }

    void fail(wgc_error error) noexcept {
        wgc_error expected = WGC_OK;
        (void)terminal.compare_exchange_strong(expected, error);
        cancel.request(); // sticky owner failure; wake all blocked operations
    }
    bool wait_for(bool Context::*flag) {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, std::chrono::seconds(2), [&] { return this->*flag; });
    }
};
std::atomic<Context*> observed_waiter{};

void waiter(void* pointer) {
    auto& context = *static_cast<Context*>(pointer);
#if defined(WGC_WINDOWS_CONTRACT_TEST)
    boundary_native_waiter_thread();
#endif
    {
        std::lock_guard lock(context.mutex);
        context.waiting = true;
        context.changed.notify_all();
    }
    context.wait_result = context.wake.wait(context.deadline, context.cancel);
    {
        std::lock_guard lock(context.mutex);
        context.complete = true;
        context.changed.notify_all();
    }
}

// Test vendor callback has C linkage and an exact integer callback signature.
extern "C" int simulated_vendor_callback(void* pointer) noexcept {
    auto& context = *static_cast<Context*>(pointer);
    if (context.terminal != WGC_OK) return -41;
    return wgc::boundary::callback([&] {
        ++context.callback_count;
        struct Active {
            Context& context;
            explicit Active(Context& c) : context(c) { ++context.active; }
            ~Active() noexcept { --context.active; }
        } active(context);
        {
            std::unique_lock lock(context.mutex);
            context.entered = true;
            context.held = true;
            context.changed.notify_all();
            const bool released = context.changed.wait_for(lock, std::chrono::seconds(2), [&] { return context.released; });
            context.held = false;
            if (!released)
                throw std::runtime_error("test release deadline");
        }
        (void)acquire(context.kind == 4 ? 0 : context.kind, context.step);
        return 7;
    }, [&](wgc_error error) noexcept { context.fail(error); }, -41);
}

void actor(void* pointer) {
    auto& context = *static_cast<Context*>(pointer);
    struct Complete {
        Context& context;
        ~Complete() noexcept { context.actor_complete = true; }
    } complete{context};
    if (context.terminal != WGC_OK) return;
    wgc::boundary::worker([&] {
        if (context.worker) {
            {
                std::unique_lock lock(context.mutex);
                context.entered = true;
                context.held = true;
                context.changed.notify_all();
                const bool released = context.changed.wait_for(lock, std::chrono::seconds(2), [&] { return context.released; });
                context.held = false;
                if (!released)
                    throw std::runtime_error("test release deadline");
            }
            (void)acquire(context.kind == 4 ? 0 : context.kind, context.step);
        } else {
            int (*callback)(void*) noexcept = &simulated_vendor_callback;
            context.callback_result = callback(&context);
        }
        if (context.terminal == WGC_OK) (void)context.wake.signal();
    }, [&](wgc_error error) noexcept { context.fail(error); });
}
}

#if defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" void boundary_native_wait_entered() noexcept {
    Context* context = observed_waiter.load();
    if (!context) return;
    (void)wgc::boundary::callback([&] {
        std::lock_guard lock(context->mutex);
        context->registered = true; context->changed.notify_all(); return 0;
    }, [&](wgc_error error) noexcept { context->fail(error); }, -1);
}
#else
extern "C" int __real_poll(pollfd*, nfds_t, int);
extern "C" int __wrap_poll(pollfd* descriptors, nfds_t count, int timeout) noexcept {
    Context* context = observed_waiter.load();
    return wgc::boundary::callback([&] {
        if (context != nullptr) {
            std::lock_guard lock(context->mutex);
            context->registered = true;
            context->changed.notify_all();
        }
        return __real_poll(descriptors, count, timeout);
    }, [&](wgc_error error) noexcept { if (context != nullptr) context->fail(error); }, -1);
}
#endif

namespace wgc::detail {
wgc_error error_name(wgc_error, const char*& name) {
    name = "partial output must not escape";
    const auto result = acquire(injected_kind, injected_step);
    if (result == WGC_OK) name = "double-ok";
    return result;
}
}

extern "C" void boundary_inject(int kind, int acquisition) {
    injected_kind = kind;
    injected_step = acquisition;
    acquired = 0; destroyed = 0; live = 0; lifetime_failures = 0;
    probe_flags = 0;
}
extern "C" int boundary_acquired() { return acquired.load(); }
extern "C" int boundary_destroyed() { return destroyed.load(); }
extern "C" int boundary_live() { return live.load(); }
extern "C" int boundary_lifetime_failures() { return lifetime_failures.load(); }
extern "C" int boundary_probe_flags() { return probe_flags.load(); }
extern "C" int boundary_contexts() { return live_contexts.load(); }
extern "C" int boundary_network_attempts() { return static_cast<int>(network_attempts()); }
extern "C" int boundary_callback_worker(int kind, int step, int worker) {
    // This test entry also contains setup exceptions, rather than asking a C
    // harness to catch C++ test failures. Product operations use the same guard.
    const auto result = wgc::boundary::call([&]() -> wgc_error {
        boundary_inject(kind, step);
        Context context;
        context.kind = kind; context.step = step; context.worker = worker;
        if (kind == 5) return WGC_INTERNAL; // deliberate missing setup control
        if (context.cancel.initialize() != wgc::Status::ok ||
            context.wake.initialize() != wgc::Status::ok ||
            context.clock.initialize() != wgc::Status::ok ||
            context.clock.now(context.deadline) != wgc::Status::ok) return WGC_INTERNAL;
        context.deadline.nanoseconds += 2000000000;
        wgc::platform::Thread waiting, running;
        // Every early failure cancels the waiter before releasing the held
        // actor, then joins while Context/callback resources remain alive.
        struct Cleanup {
            Context& context;
            wgc::platform::Thread& waiting;
            wgc::platform::Thread& running;
            ~Cleanup() noexcept {
                context.cancel.request();
                {
                    std::lock_guard lock(context.mutex);
                    context.released = true;
                    context.changed.notify_all();
                }
                const auto actor_status = running.join();
                const auto waiter_status = waiting.join();
                if (context.kind == 4 && (probe_flags.load() & injected_while_held)) {
                    if (actor_status == wgc::Status::ok) probe_flags.fetch_or(actor_joined);
                    if (waiter_status == wgc::Status::ok) probe_flags.fetch_or(waiter_joined);
                    if (context.actor_complete) probe_flags.fetch_or(actor_completed);
                    if (context.complete && context.wait_result == wgc::Status::cancelled)
                        probe_flags.fetch_or(waiter_canceled_completed);
                    if (context.cancel.requested()) probe_flags.fetch_or(cancellation_requested);
                }
                observed_waiter = nullptr;
            }
        } cleanup{context, waiting, running};
        observed_waiter = &context;
        if (waiting.start(waiter, &context) != wgc::Status::ok ||
            !context.wait_for(&Context::registered)) return WGC_INTERNAL;
        if (kind == 6) return WGC_INTERNAL; // no actor held: must reject probe
        if (
            running.start(actor, &context) != wgc::Status::ok ||
            !context.wait_for(&Context::entered)) return WGC_INTERNAL;
        if (!worker && context.active != 1) return WGC_INTERNAL;
        if (kind == 4) {
            {
                std::lock_guard lock(context.mutex);
                if (!context.registered || !context.entered || !context.held || context.released ||
                    context.complete || context.actor_complete ||
                    (!worker && context.active != 1)) return WGC_INTERNAL;
                probe_flags.fetch_or(injected_while_held);
            }
            throw HeldCleanupProbe{};
        }
        {
            std::lock_guard lock(context.mutex);
            context.released = true;
            context.changed.notify_all();
        }
        if (!context.wait_for(&Context::complete)) return WGC_INTERNAL;
        if (running.join() != wgc::Status::ok || waiting.join() != wgc::Status::ok)
            return WGC_INTERNAL;
        const auto expected = kind == 1 ? WGC_RESOURCE : kind ? WGC_INTERNAL : WGC_OK;
        if (context.terminal != expected || context.active != 0 ||
            live != 0 || acquired != destroyed || acquired != (kind ? step : 3))
            return WGC_INTERNAL;
        if (context.wait_result != (kind ? wgc::Status::cancelled : wgc::Status::ok))
            return WGC_INTERNAL;
        if (!worker && (context.callback_count != 1 || context.callback_result != (kind ? -41 : 7)))
            return WGC_INTERNAL;
        // Sticky failure denies new admission, and callback storage survives
        // through worker join. A second signal cannot replace the first cause.
        if (kind) {
            context.fail(WGC_DENIED);
            if (context.terminal != expected || !context.cancel.requested()) return WGC_INTERNAL;
            const auto prior = acquired.load();
            actor(&context);
            if (simulated_vendor_callback(&context) != -41 || acquired != prior ||
                context.callback_count != (worker ? 0 : 1)) return WGC_INTERNAL;
        }
        return WGC_OK;
    }, []() noexcept {});
    if (kind >= 4) {
        // INTERNAL is reserved for the intended mapped probe exception. Any
        // setup/check/timeout/cleanup mismatch has a distinct harness outcome.
        if (kind != 4 || result != WGC_INTERNAL || probe_flags != BOUNDARY_PROBE_ALL ||
            live_contexts != 0 || acquired != 3 || destroyed != 3 || live != 0 ||
            lifetime_failures != 0) return WGC_INVALID;
    }
    return result;
}

#if defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" int contract_network_positive() noexcept;
extern "C" int boundary_network_control() { return contract_network_positive(); }
#else
extern "C" int socket(int, int, int) noexcept;
extern "C" int boundary_network_control() {
    const auto before = network_attempts();
    const int result = socket(2, 2, 0);
    return result == -1 && network_attempts() == before + 1 ? 0 : 1;
}
#endif
