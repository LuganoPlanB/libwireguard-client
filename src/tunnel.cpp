// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/tunnel.hpp"
#include "internal/engine.hpp"
#include "internal/runtime.hpp"
#include "config.hpp"
#include "dns.hpp"
#include "datagram.hpp"
#include <atomic>
#include <limits>
#include <new>
#include <utility>

namespace wgc {
namespace { std::atomic_flag tunnel_slot = ATOMIC_FLAG_INIT; }
struct Tunnel::Impl {
    // Control serializes public close/cancel/status. Callbacks never take it.
    platform::Mutex control;
    platform::Event drained;
    platform::Cancellation drain_wait;
    platform::Clock gate_clock;
    std::unique_ptr<ConfigSnapshot> config;
    Owner owner; // engine is stopped before owner, contexts survive both joins
    Engine engine;
    TunnelStatus snapshot;
    static constexpr std::uint64_t shut = std::uint64_t{1} << 63;
    // One word linearizes admission with close. Only the owner submits, and
    // CAS makes one attempt: no blocking gate lock, retry loop or allocation.
    std::atomic<std::uint64_t> admission{shut};
    bool claimed{}, closed{}, closing{}, owner_started{}, engine_started{};
    std::atomic<std::uint64_t> active_calls{shut};
    std::atomic<Status> caller_failure{Status::closed};
    std::atomic<Status> gate_failure{Status::ok};
    std::atomic<unsigned> resolver_calls{};
    ~Impl() { shutdown(); }
    static Status queued(void* context, Packet packet) noexcept {
        return static_cast<Impl*>(context)->owner.queue_transmit(std::move(packet));
    }
    static Status transmit(void* context, Packet packet) noexcept {
        auto& self = *static_cast<Impl*>(context);
        auto current = self.admission.load();
        if (current & shut) return Status::closed;
        if (!self.admission.compare_exchange_strong(current, current + 1))
            return current & shut ? Status::closed : Status::exhausted;
        const auto result = self.engine.submit(std::move(packet));
        const auto previous = self.admission.fetch_sub(1);
        if ((previous & ~shut) == 1) {
            const auto signaled = self.drained.signal();
            if (signaled != Status::ok) {
                self.gate_failure.store(signaled);
                self.admission.fetch_or(shut);
            }
        }
        return result;
    }
    void latch(Status cause) noexcept {
        if (cause != Status::ok && snapshot.terminal == Status::ok) snapshot.terminal = cause;
    }
    void capture() noexcept {
        EngineStats current;
        if (engine_started) {
            const auto result = engine.stats(current);
            if (result == Status::ok) {
                snapshot.transmitted = current.transmitted; snapshot.received = current.received;
                snapshot.authenticated = snapshot.authenticated || current.authenticated;
            } else latch(result);
            latch(engine.status());
        }
        if (owner_started) latch(owner.status());
        latch(gate_failure.load());
    }
    void close_gate() noexcept {
        admission.fetch_or(shut);
        while (admission.load() & ~shut) {
            Deadline now;
            auto status = gate_clock.now(now);
            if (status == Status::ok) {
                constexpr std::uint64_t interval = 10000000;
                constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
                const Deadline deadline{now.nanoseconds > maximum - interval ? maximum : now.nanoseconds + interval};
                status = drained.wait(deadline, drain_wait);
            }
            if (status != Status::ok && status != Status::timed_out) {
                latch(status);
                // Event/clock failure cannot skip quiescence. Join the sole
                // producer, retaining its packet adapter through engine join.
                owner.stop();
            }
        }
    }
    void shutdown() noexcept {
        if (closed) return;
        closing = true;
        caller_failure.store(Status::closed); active_calls.fetch_or(shut);
        // Mark queued flow work canceled before closing its output gate. An
        // already running owner send may finish; otherwise a gate rejection
        // could become a flow-local ERR_IF before cancellation is published.
        capture(); owner.cancel_streams(); close_gate();
        while (active_calls.load() & ~shut) {
            Deadline now;
            auto status = gate_clock.now(now);
            if (status == Status::ok) {
                constexpr std::uint64_t interval = 10000000;
                constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
                status = drained.wait({now.nanoseconds > maximum - interval ? maximum : now.nanoseconds + interval}, drain_wait);
            }
            if (status != Status::ok && status != Status::timed_out) {
                latch(status); owner.stop();
            }
        }
        latch(engine.stop()); owner.stop();
        if (owner_started) latch(owner.status());
        latch(gate_failure.load());
        owner = Owner{};
        config.reset(); // serialized, including error close; before slot reuse
        drained = platform::Event{};
        drain_wait = platform::Cancellation{};
        gate_clock = platform::Clock{};
        snapshot.closed = true; closed = true;
        if (claimed) { tunnel_slot.clear(); claimed = false; }
    }
};
Tunnel::Tunnel() noexcept = default;
Tunnel::~Tunnel() = default;
Status Tunnel::open(std::unique_ptr<ConfigSnapshot> snapshot) noexcept {
    if (impl_) return Status::invalid_argument;
    if (!snapshot || Owner::on_stack_thread()) return Status::invalid_argument;
    const auto config = snapshot->view();
    if (tunnel_slot.test_and_set()) return Status::busy;
    bool claimed = true;
    try {
        auto next = std::make_unique<Impl>(); next->claimed = true; claimed = false;
        next->config = std::move(snapshot);
        for (auto status : {next->control.initialize(), next->drained.initialize(), next->drain_wait.initialize(), next->gate_clock.initialize()})
            if (status != Status::ok) return status;
        auto status = next->owner.start(config, {Impl::transmit, next.get(), nullptr});
        if (status != Status::ok) return status;
        next->owner_started = true;
        status = next->engine.start(config, {next->owner.packet_ops(), Impl::queued, next.get()});
        if (status != Status::ok) return status;
        next->engine_started = true;
        status = next->owner.status();
        if (status != Status::ok) return status;
        if (!next->owner.ready()) return Status::closed;
        next->admission.store(0);
        next->caller_failure.store(Status::ok); next->active_calls.store(0);
        impl_ = std::move(next); return Status::ok;
    } catch (const std::bad_alloc&) {
        if (claimed) { snapshot.reset(); tunnel_slot.clear(); }
        return Status::exhausted;
    } catch (...) {
        if (claimed) { snapshot.reset(); tunnel_slot.clear(); }
        return Status::system_error;
    }
}
Status Tunnel::status(TunnelStatus& out) noexcept {
    out = {};
    if (!impl_) return Status::closed;
    platform::Lock lock;
    const auto result = platform::Lock::acquire(impl_->control, lock);
    if (result != Status::ok) return result;
    if (!impl_->closed) impl_->capture();
    out = impl_->snapshot; return Status::ok;
}
Status Tunnel::cancel() noexcept {
    if (Owner::on_stack_thread()) return Status::invalid_argument;
    if (!impl_) return Status::closed;
    platform::Lock lock;
    const auto result = platform::Lock::acquire(impl_->control, lock);
    if (result != Status::ok) return result;
    if (impl_->closed) return Status::closed;
    impl_->capture(); impl_->snapshot.cancelled = true;
    impl_->caller_failure.store(Status::cancelled); impl_->active_calls.fetch_or(Impl::shut);
    impl_->owner.cancel_streams(); impl_->close_gate(); impl_->engine.cancel(); return Status::ok;
}
Status Tunnel::dial_stream(Endpoint destination, Deadline deadline, std::shared_ptr<Stream>& out) noexcept {
    out.reset();
    // Pin owner/resources using the same atomic admission as stream IO. Dial
    // never holds control while waiting for owner slots or network readiness.
    const auto result = begin_call();
    if (result != Status::ok) return result;
    const auto admitted = impl_->owner.dial_stream(destination, deadline, out, impl_->caller_failure);
    if (admitted != Status::ok) end_call();
    return admitted;
}
Status Tunnel::begin_call() noexcept {
    if (!impl_) return Status::closed;
    auto* state = impl_.get();
    // One atomic admission step does not wait behind close/control or another
    // stream. Rejected calls touch only retained atomic storage, never events,
    // owner state or resources that close can already have released.
    auto current = state->active_calls.load();
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        if (current & Impl::shut) return state->caller_failure.load();
        if (current == Impl::shut - 1) return Status::exhausted;
        if (state->active_calls.compare_exchange_weak(current, current + 1)) return Status::ok;
    }
    return Status::exhausted;
}
Status Tunnel::open_datagram(Endpoint destination, std::shared_ptr<Datagram>& out, bool wait_for_slot) noexcept {
    out.reset();
    const auto result = begin_call();
    if (result != Status::ok) return result;
    const auto admitted = impl_->owner.open_datagram(destination, out, impl_->caller_failure, wait_for_slot);
    if (admitted != Status::ok) end_call();
    return admitted;
}
Status Tunnel::datagram_stats(DatagramQueueStats& out) noexcept {
    out = {};
    const auto result = begin_call();
    if (result != Status::ok) return result;
    out = impl_->owner.datagram_stats(); end_call(); return Status::ok;
}
Status Tunnel::resolve_addresses(std::string_view text, AddressFamily family, Deadline deadline,
                                std::span<Address> answers, std::size_t& count) noexcept {
    count = 0;
    if (!impl_ || !impl_->config) return Status::closed;
    auto active = impl_->resolver_calls.load();
    bool admitted = false;
    for (unsigned attempt = 0; attempt < dns::maximum_lookups; ++attempt) {
        if (active >= dns::maximum_lookups) return Status::exhausted;
        if (impl_->resolver_calls.compare_exchange_weak(active, active + 1)) { admitted = true; break; }
    }
    if (!admitted) return Status::exhausted;
    struct Call { std::atomic<unsigned>& count; ~Call() { count.fetch_sub(1); } } call{impl_->resolver_calls};
    return dns::lookup(*this, impl_->config->view(), text, family, deadline, answers, count);
}
void Tunnel::end_call() noexcept {
    auto* state = impl_.get();
    if (!state) return;
    // Keep resources pinned through the notification. The decrement is the
    // final shared access; shutdown may destroy events as soon as it sees zero.
    // A notification consumed before this decrement is covered by its bounded
    // ten-millisecond count recheck.
    (void)state->drained.signal();
    state->active_calls.fetch_sub(1);
}
Status Tunnel::close() noexcept {
    if (Owner::on_stack_thread()) return Status::invalid_argument;
    if (!impl_) return Status::ok;
    platform::Lock lock;
    const auto result = platform::Lock::acquire(impl_->control, lock);
    if (result != Status::ok) return result;
    impl_->shutdown();
    return impl_->snapshot.terminal;
}
}
