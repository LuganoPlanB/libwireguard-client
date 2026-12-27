#include "internal/tunnel.hpp"
#include "internal/engine.hpp"
#include "internal/runtime.hpp"
#include "config.hpp"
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
    bool claimed{}, closed{}, owner_started{}, engine_started{};
    std::atomic<Status> gate_failure{Status::ok};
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
        capture(); close_gate();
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
    // IPv6 owner integration has a separate milestone. No implicit downgrade.
    if (config.local_addresses.size() != 1 || config.local_addresses[0].family != AddressFamily::ipv4)
        return Status::unsupported;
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
    impl_->close_gate(); impl_->engine.cancel(); return Status::ok;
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
