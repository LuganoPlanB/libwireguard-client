// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "stream.hpp"
#include "packet_validation.hpp"
#include "internal/policy.hpp"
#include "internal/runtime.hpp"
#include "vendor_prefix.h"
#include "internal/lwip_address.hpp"
extern "C" {
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
}
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace wgc {
namespace {
constexpr auto infinity = std::numeric_limits<std::uint64_t>::max();
void add(std::uint64_t& value, std::size_t count) noexcept {
    value = count > infinity - value ? infinity : value + count;
}
Status failure(err_t error) noexcept {
    if (error == ERR_RST || error == ERR_ABRT) return Status::reset;
    if (error == ERR_MEM || error == ERR_BUF) return Status::exhausted;
    if (error == ERR_RTE) return Status::denied;
    if (error == ERR_TIMEOUT) return Status::timed_out;
    return Status::system_error;
}
}
struct Stream::Impl {
    platform::Mutex mutex;
    platform::Event dial_event, read_event, write_event;
    platform::Cancellation wait_token;
    platform::Clock clock;
    std::atomic<Status> terminal{Status::ok};
    // busy = pending; contended = an on-time callback made readiness visible;
    // ok = success published by the sole dialing caller. All other values are
    // final failures. Cancel/error may claim pending or unpublished readiness.
    std::atomic<Status> dial{Status::busy};
    std::atomic<bool> reader{}, writer{};
    Endpoint destination;
    Deadline deadline;
    // Used only by the dialing caller while Tunnel's active-call admission
    // pins this generation. Retained stream IO never dereferences this pointer.
    const std::atomic<Status>* dial_interrupted{};
    // Only the owner accesses these vendor values, even after tcp_err frees pcb.
    tcp_pcb* pcb{};
    PacketPolicy* policy{};
    FlowId permission{};
    bool started{}, registered{}, retired{}, close_requested{}, close_complete{};
    std::atomic<bool> eof{};
    std::array<std::byte, stream_receive_capacity> receive{};
    std::size_t head{}, size{}, credit{};
    std::array<std::byte, stream_write_capacity> pending{};
    std::size_t write_head{}, write_size{};
    std::atomic<bool> write_retry{true};
    std::atomic<std::uint64_t> refused{};
    pbuf* closing_payload{}; // owner-only pbuf ownership after TX half-close
    std::atomic<std::size_t> closing_size{};
    std::atomic<std::uint64_t> closing_retained{};
    StreamStats counters;
    void (*wake)(void*) noexcept{};
    void* context{};
    void record_failure(Status cause) noexcept {
        auto current = dial.load();
        while (current == Status::busy || current == Status::contended)
            if (dial.compare_exchange_weak(current, cause)) break;
        auto expected = Status::ok;
        (void)terminal.compare_exchange_strong(expected, cause);
    }
    void signal(platform::Event& event) noexcept {
        const auto status = event.signal();
        if (status != Status::ok) {
            record_failure(status);
            // A failed event signal cannot strand a close behind a waiter.
            // The independent cancellation descriptor wakes all directions.
            wait_token.request();
        }
    }
    void notify() noexcept { signal(dial_event); signal(read_event); signal(write_event); }
    Status lock_queue(platform::Lock& out, platform::Event& event, Deadline limit) noexcept {
        for (;;) {
            const auto cause = terminal.load();
            if (cause != Status::ok) return cause;
            const auto locked = platform::Lock::try_acquire(mutex, out);
            if (locked != Status::exhausted) return locked;
            Deadline now;
            const auto sampled = clock.now(now);
            if (sampled != Status::ok) return sampled;
            const auto observed = terminal.load();
            if (observed != Status::ok) return observed;
            if (now.nanoseconds >= limit.nanoseconds) return Status::timed_out;
            const auto retry = now.nanoseconds > infinity - 1000000 ? infinity : now.nanoseconds + 1000000;
            const auto waited = event.wait({std::min(limit.nanoseconds, retry)}, wait_token);
            if (waited != Status::ok && waited != Status::timed_out) {
                const auto failure = terminal.load();
                return failure == Status::ok ? waited : failure;
            }
        }
    }
    void kick() noexcept { if (wake) wake(context); } // mutex protects context lifetime
    void fail(Status cause) noexcept {
        record_failure(cause);
        notify();
    }
    void expire() noexcept {
        auto expected_dial = Status::busy;
        // Previously observed on-time readiness wins over timeout. A callback
        // running after the deadline never creates that readiness.
        if (dial.compare_exchange_strong(expected_dial, Status::timed_out)) {
            auto expected = Status::ok;
            (void)terminal.compare_exchange_strong(expected, Status::timed_out);
            notify();
        }
    }
    bool established() const noexcept {
        const auto state = dial.load();
        return state == Status::contended || state == Status::ok;
    }
    static void error(void* context, err_t cause) noexcept {
        auto& self = *static_cast<Impl*>(context);
        self.pcb = nullptr; // lwIP already freed it; never detach/abort it here
        if (cause == ERR_CLSD) { self.eof.store(true); self.notify(); }
        else self.fail(failure(cause));
    }
    static err_t connected(void* context, tcp_pcb*, err_t cause) noexcept {
        auto& self = *static_cast<Impl*>(context);
        if (cause == ERR_OK) {
            Deadline now;
            const auto clock = self.clock.now(now);
            if (clock != Status::ok) self.fail(clock);
            else if (now.nanoseconds >= self.deadline.nanoseconds) self.expire();
            else {
                auto pending = Status::busy;
                (void)self.dial.compare_exchange_strong(pending, Status::contended);
            }
        } else self.fail(failure(cause));
        self.signal(self.dial_event); return ERR_OK;
    }
    bool copy_received(pbuf* packet) noexcept { // queue lock held, owner only
        if (packet->tot_len > receive.size() - size) return false;
        const auto count = packet->tot_len;
        const auto tail = (head + size) % receive.size();
        const auto first = std::min<std::size_t>(count, receive.size() - tail);
        if (pbuf_copy_partial(packet, receive.data() + tail, static_cast<u16_t>(first), 0) != first ||
            pbuf_copy_partial(packet, receive.data(), static_cast<u16_t>(count - first), static_cast<u16_t>(first)) != count - first) return false;
        size += count; counters.receive_peak = std::max(counters.receive_peak, size);
        add(counters.received, count); pbuf_free(packet); signal(read_event); return true;
    }
    static err_t received(void* context, tcp_pcb* pcb, pbuf* packet, err_t cause) noexcept {
        auto& self = *static_cast<Impl*>(context);
        if (cause != ERR_OK) return cause;
        // lwIP does not retain a refused null-pbuf indication. It follows all
        // accepted payload callbacks, and must survive an occupied queue lock.
        if (!packet) { self.eof.store(true); self.signal(self.read_event); return ERR_OK; }
        platform::Lock lock;
        const auto locked = platform::Lock::try_acquire(self.mutex, lock);
        if (self.closing_payload || (locked != Status::ok && pcb->state != ESTABLISHED && pcb->state != CLOSE_WAIT)) {
            // After TX shutdown, FIN/ACK may retire a PCB before lwIP retries
            // refused_data. Own these pbufs explicitly until the queue lock is
            // available. No tcp_recved means at most one effective window of
            // payload can accumulate, also bounded by the fixed vendor pools.
            if (packet->tot_len > stream_receive_capacity - self.closing_size.load()) return ERR_MEM;
            const auto count = packet->tot_len;
            if (self.closing_payload) pbuf_cat(self.closing_payload, packet);
            else self.closing_payload = packet;
            self.closing_size.fetch_add(count);
            auto prior = self.closing_retained.load(); self.closing_retained.store(prior == infinity ? infinity : prior + 1);
            self.signal(self.read_event); return ERR_OK;
        }
        if (locked != Status::ok) {
            const auto prior = self.refused.load(); self.refused.store(prior == infinity ? infinity : prior + 1);
            return ERR_MEM;
        }
        // ERR_MEM retains the original pbuf with lwIP, without copying/freeing
        // any prefix. Credit is returned only after a public read consumes it.
        if (!self.copy_received(packet)) {
            const auto prior = self.refused.load(); self.refused.store(prior == infinity ? infinity : prior + 1);
            return ERR_MEM;
        }
        return ERR_OK;
    }
    static err_t sent(void* context, tcp_pcb*, u16_t) noexcept {
        auto& self = *static_cast<Impl*>(context);
        self.write_retry.store(true); self.kick_owner(); return ERR_OK;
    }
    static err_t poll(void* context, tcp_pcb*) noexcept {
        auto& self = *static_cast<Impl*>(context);
        self.write_retry.store(true); self.kick_owner(); return ERR_OK;
    }
    void kick_owner() noexcept { // owner context is valid throughout callbacks
        if (wake) wake(context);
    }
    void detach(bool clear_argument = true) noexcept {
        if (pcb) {
            if (clear_argument) tcp_arg(pcb, nullptr);
            tcp_err(pcb, nullptr); tcp_recv(pcb, nullptr);
            tcp_sent(pcb, nullptr); tcp_poll(pcb, nullptr, 0);
        }
    }
    // TIME_WAIT can be freed silently by timers or allocator pressure. Compare
    // addresses against owner-only live lists before dereferencing our token;
    // callback_arg also rejects an address reused for another stream's PCB.
    void refresh_pcb() noexcept {
        if (!pcb || !registered) return; // new/bound CLOSED PCBs have no timers
        for (auto* active = tcp_active_pcbs; active; active = active->next)
            if (active == pcb && active->callback_arg == this) return;
        for (auto* waiting = tcp_tw_pcbs; waiting; waiting = waiting->next)
            if (waiting == pcb) {
                if (waiting->callback_arg != this) { pcb = nullptr; return; }
                // Keep only an identity marker while our slot retains state;
                // TIME_WAIT invokes no user callbacks. Cancel/stop removes it
                // before releasing state; silent expiry is detected above.
                detach(false);
                eof.store(true); return;
            }
        pcb = nullptr;
    }
    void abort() noexcept {
        refresh_pcb();
        if (pcb) { detach(); auto* old = std::exchange(pcb, nullptr); tcp_abort(old); }
        if (closing_payload) { pbuf_free(closing_payload); closing_payload = nullptr; closing_size.store(0); }
        if (permission.value) { (void)policy->retire_flow(permission); permission = {}; }
    }
};
struct Streams::Impl {
    ConfigView config;
    PacketPolicy* policy{};
    platform::Mutex mutex;
    std::array<std::shared_ptr<Stream>, stream_limit> slots{};
    void (*wake)(void*) noexcept{};
    void* context{};
    bool stopped{};
    std::atomic<unsigned> dial_waiters{};
};
Stream::Stream(std::unique_ptr<Impl> value) noexcept : impl_(std::move(value)) {}
Stream::~Stream() = default;
Streams::Streams() noexcept = default;
Streams::~Streams() = default;
Status Streams::initialize(const ConfigView& config, PacketPolicy& policy, void (*wake)(void*) noexcept, void* context) noexcept {
    try {
        auto next = std::make_unique<Impl>(); next->config = config; next->policy = &policy;
        next->wake = wake; next->context = context;
        const auto result = next->mutex.initialize();
        if (result != Status::ok) return result;
        impl_ = std::move(next); return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Status Streams::dial(Endpoint destination, Deadline deadline, std::shared_ptr<Stream>& out, const std::atomic<Status>& interrupted) noexcept {
    out.reset();
    if (!impl_) return Status::closed;
    try {
        platform::Clock clock;
        auto result = clock.initialize();
        if (result != Status::ok) return result;
        struct Waiter {
            std::atomic<unsigned>* count{};
            ~Waiter() { if (count) count->fetch_sub(1); }
        } waiter;
        // Destroy temporary wake owners before returning their admission permit.
        platform::Event retry;
        platform::Cancellation token;
        bool waiting = false;
        platform::Lock lock;
        for (;;) {
            if (interrupted.load() != Status::ok) return Status::cancelled;
            result = platform::Lock::try_acquire(impl_->mutex, lock);
            if (result != Status::ok && result != Status::exhausted) return result;
            Deadline now;
            const auto sampled = clock.now(now);
            if (sampled != Status::ok) return sampled;
            if (interrupted.load() != Status::ok) return Status::cancelled;
            if (now.nanoseconds >= deadline.nanoseconds) return Status::timed_out;
            if (result == Status::ok) break;
            if (!waiting) {
                auto count = impl_->dial_waiters.load();
                for (unsigned attempt = 0; attempt < 32 && count < stream_limit; ++attempt)
                    if (impl_->dial_waiters.compare_exchange_weak(count, count + 1)) { waiter.count = &impl_->dial_waiters; break; }
                if (!waiter.count) return Status::exhausted;
                result = retry.initialize();
                if (result != Status::ok) return result;
                result = token.initialize();
                if (result != Status::ok) return result;
                waiting = true;
            }
            const auto until = now.nanoseconds > infinity - 1000000 ? infinity : now.nanoseconds + 1000000;
            result = retry.wait({std::min(deadline.nanoseconds, until)}, token);
            if (result != Status::ok && result != Status::timed_out) return result;
        }
        if (impl_->stopped) return Status::closed;
        if (destination.port == 0) return Status::invalid_argument;
        if (check_destination(destination.address, impl_->config) != Status::ok) return Status::denied;
        // Retired published handles still own their rings/events and therefore
        // keep charging this generation's fixed quota. The last public release
        // makes that slot reclaimable here without an owner timer. Unpublished
        // failures that never started a PCB are equally safe to reclaim here.
        for (auto& held : impl_->slots)
            if (held && held.use_count() == 1 && held->impl_->terminal.load() != Status::ok &&
                (held->impl_->retired || !held->impl_->started)) held.reset();
        auto slot = std::find(impl_->slots.begin(), impl_->slots.end(), nullptr);
        if (slot == impl_->slots.end()) { impl_->wake(impl_->context); return Status::exhausted; }
        auto state = std::make_unique<Stream::Impl>();
        for (auto status : {state->mutex.initialize(), state->dial_event.initialize(), state->read_event.initialize(),
                            state->write_event.initialize(), state->wait_token.initialize(), state->clock.initialize()})
            if (status != Status::ok) return status;
        state->destination = destination; state->deadline = deadline; state->policy = impl_->policy;
        state->dial_interrupted = &interrupted;
        state->wake = impl_->wake; state->context = impl_->context;
        Deadline admitted_at;
        result = clock.now(admitted_at);
        if (result != Status::ok) return result;
        if (interrupted.load() != Status::ok) return Status::cancelled;
        if (admitted_at.nanoseconds >= deadline.nanoseconds) return Status::timed_out;
        auto stream = std::make_shared<Stream>(std::move(state));
        *slot = stream; out = std::move(stream); impl_->wake(impl_->context); return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Deadline Streams::drive(Deadline now) noexcept {
    Deadline next{infinity};
    if (!impl_) return next;
    platform::Lock slots_lock;
    if (platform::Lock::try_acquire(impl_->mutex, slots_lock) != Status::ok)
        return {now.nanoseconds > infinity - 1000000 ? infinity : now.nanoseconds + 1000000};
    for (auto& slot : impl_->slots) {
        if (!slot) continue;
        auto& self = *slot->impl_;
        self.refresh_pcb(); // PCB lifetime is owner-only, independent of IO lock
        platform::Lock lock;
        if (platform::Lock::try_acquire(self.mutex, lock) != Status::ok) {
            next.nanoseconds = std::min(next.nanoseconds, now.nanoseconds > infinity - 1000000 ? infinity : now.nanoseconds + 1000000);
            continue;
        }
        if (now.nanoseconds >= self.deadline.nanoseconds) self.expire();
        if (self.terminal.load() != Status::ok) {
            if (!self.retired) { self.abort(); self.wake = nullptr; self.context = nullptr; self.retired = true; }
            if (slot.use_count() == 1) { lock = {}; slot.reset(); }
            continue;
        }
        if (self.closing_payload && self.copy_received(self.closing_payload)) {
            self.closing_payload = nullptr; self.closing_size.store(0);
        }
        if (!self.started) {
            self.started = true;
            const auto* assigned = local_address(impl_->config, self.destination.address.family);
            if (!assigned) { self.fail(Status::denied); next = now; continue; }
            const auto local = stack_address(*assigned), remote = stack_address(self.destination.address);
            self.pcb = tcp_new_ip_type(IP_GET_TYPE(&local));
            if (!self.pcb) { self.fail(Status::exhausted); next = now; continue; }
            auto error = tcp_bind(self.pcb, &local, 0);
            if (error == ERR_OK) error = impl_->policy->permit_flow(InnerProtocol::tcp,
                {*assigned, self.pcb->local_port}, self.destination, self.permission) == Status::ok ? err_t{ERR_OK} : err_t{ERR_RTE};
            if (error != ERR_OK) { self.fail(failure(error)); next = now; continue; }
            tcp_arg(self.pcb, &self); tcp_err(self.pcb, Stream::Impl::error);
            tcp_recv(self.pcb, Stream::Impl::received); tcp_sent(self.pcb, Stream::Impl::sent);
            tcp_poll(self.pcb, Stream::Impl::poll, 2);
            error = tcp_connect(self.pcb, &remote, self.destination.port, Stream::Impl::connected);
            if (error != ERR_OK) { self.fail(failure(error)); next = now; continue; }
            self.registered = true;
        }
        if (self.close_requested && self.eof.load() && (!self.pcb || self.pcb->state == TIME_WAIT) && !self.close_complete) {
            self.close_complete = true; self.signal(self.write_event);
        }
        if (self.started && !self.pcb && self.eof.load() && !self.closing_payload) {
            self.abort(); self.retired = true; self.wake = nullptr; self.context = nullptr;
            self.notify(); continue;
        }
        if (!self.established()) next.nanoseconds = std::min(next.nanoseconds, self.deadline.nanoseconds);
        const bool active = self.pcb && self.pcb->state != TIME_WAIT;
        if (active && self.credit) {
            add(self.counters.credited, self.credit);
            tcp_recved(self.pcb, static_cast<u16_t>(self.credit)); self.credit = 0;
        }
        if (active && self.established() && self.write_size && self.write_retry.exchange(false)) {
            const auto count = std::min({self.write_size, static_cast<std::size_t>(tcp_sndbuf(self.pcb)), self.pending.size() - self.write_head});
            if (count) {
                const auto error = tcp_write(self.pcb, self.pending.data() + self.write_head, static_cast<u16_t>(count), TCP_WRITE_FLAG_COPY);
                if (error == ERR_OK) {
                    self.write_head = (self.write_head + count) % self.pending.size(); self.write_size -= count;
                    add(self.counters.submitted, count);
                    self.write_retry.store(true); (void)tcp_output(self.pcb); self.signal(self.write_event);
                    if (self.write_size) next = now; // another bounded turn after actual progress
                } else if (error == ERR_MEM) add(self.counters.write_pressure, 1);
                else { self.fail(failure(error)); next = now; }
            }
        }
        // Existing ESTABLISHED/CLOSE_WAIT refused_data must be retried before
        // local FIN can permit TIME_WAIT retirement to discard that payload.
        if (active && self.close_requested && !self.write_size && !self.close_complete && !self.pcb->refused_data) {
            if (self.pcb->state != ESTABLISHED && self.pcb->state != CLOSE_WAIT) {
                self.close_complete = true; self.signal(self.write_event);
            } else if (self.write_retry.exchange(false)) {
                const auto error = tcp_shutdown(self.pcb, 0, 1);
                if (error == ERR_OK) {
                    // ERR_OK with TF_CLOSEPEND means lwIP still owns the retry.
                    // Success is visible only once FIN entered the send queue.
                    self.close_complete = self.pcb->state != ESTABLISHED && self.pcb->state != CLOSE_WAIT;
                    if (self.close_complete) self.signal(self.write_event);
                } else if (error != ERR_MEM) { self.fail(failure(error)); next = now; }
            }
        }
    }
    return next;
}
void Streams::cancel() noexcept {
    if (!impl_) return;
    platform::Lock lock;
    if (platform::Lock::acquire(impl_->mutex, lock) != Status::ok) return;
    impl_->stopped = true;
    for (auto& slot : impl_->slots) if (slot) (void)slot->cancel();
}
void Streams::stop(Status cause) noexcept {
    if (!impl_) return;
    platform::Lock slots_lock;
    if (platform::Lock::acquire(impl_->mutex, slots_lock) != Status::ok) return;
    impl_->stopped = true;
    for (auto& slot : impl_->slots) if (slot) {
        auto& self = *slot->impl_;
        platform::Lock lock;
        if (platform::Lock::acquire(self.mutex, lock) != Status::ok) continue;
        self.fail(cause); self.abort(); self.wake = nullptr; self.context = nullptr; self.retired = true;
        lock = {}; slot.reset();
    }
}
Status Stream::connected(Deadline deadline) noexcept {
    auto& self = *impl_;
    for (;;) {
        if (self.dial_interrupted->load() != Status::ok) self.fail(Status::cancelled);
        auto state = self.dial.load();
        if (state == Status::contended) {
            if (self.dial.compare_exchange_strong(state, Status::ok)) {
                if (self.dial_interrupted->load() != Status::ok) {
                    self.fail(Status::cancelled); return Status::cancelled;
                }
                return Status::ok;
            }
            continue;
        }
        if (state != Status::busy) return state;
        Deadline now;
        const auto sampled = self.clock.now(now);
        if (sampled != Status::ok) { self.fail(sampled); continue; }
        if (now.nanoseconds >= deadline.nanoseconds) { self.expire(); continue; }
        const auto retry = now.nanoseconds > infinity - 1000000 ? infinity : now.nanoseconds + 1000000;
        const auto result = self.dial_event.wait({std::min(deadline.nanoseconds, retry)}, self.wait_token);
        // All dial outcome transitions are atomic. In particular, expiry must
        // not reacquire a queue mutex held by tcp_connect or an IO callback.
        if (result != Status::ok && result != Status::timed_out) self.fail(result);
    }
}
Status Stream::cancel() noexcept {
    auto& self = *impl_;
    self.fail(Status::cancelled);
    platform::Lock lock;
    const auto result = platform::Lock::try_acquire(self.mutex, lock);
    if (result == Status::ok) self.kick();
    // A held caller/actor lock is already retried by owner, or has an active
    // PCB timer. Notification above wakes public waiters without that lock.
    return result == Status::exhausted ? Status::ok : result;
}
Status Stream::read(std::span<std::byte> bytes, std::size_t& count, Deadline deadline) noexcept {
    count = 0;
    auto& self = *impl_;
    if (self.reader.exchange(true)) return Status::busy;
    struct Guard { std::atomic<bool>& flag; ~Guard() { flag.store(false); } } guard{self.reader};
    Status waited = Status::ok;
    for (;;) {
        {
            platform::Lock lock;
            const auto result = self.lock_queue(lock, self.read_event, deadline);
            if (result != Status::ok) return result;
            const auto current = self.terminal.load();
            if (current != Status::ok) return current;
            if (self.size) {
                auto expected = Status::ok;
                if (!self.terminal.compare_exchange_strong(expected, Status::ok)) return expected;
                count = std::min(bytes.size(), self.size);
                const auto first = std::min(count, self.receive.size() - self.head);
                std::memcpy(bytes.data(), self.receive.data() + self.head, first);
                std::memcpy(bytes.data() + first, self.receive.data(), count - first);
                self.head = (self.head + count) % self.receive.size(); self.size -= count; self.credit += count;
                add(self.counters.consumed, count);
                self.kick(); return Status::ok;
            }
            if (self.eof.load() && !self.closing_size.load()) return Status::closed;
            if (waited != Status::ok) return waited;
        }
        waited = self.read_event.wait(deadline, self.wait_token);
    }
}
Status Stream::write(std::span<const std::byte> bytes, std::size_t& count, Deadline deadline) noexcept {
    count = 0;
    auto& self = *impl_;
    if (self.writer.exchange(true)) return Status::busy;
    struct Guard { std::atomic<bool>& flag; ~Guard() { flag.store(false); } } guard{self.writer};
    Status waited = Status::ok;
    for (;;) {
        {
            platform::Lock lock;
            const auto result = self.lock_queue(lock, self.write_event, deadline);
            if (result != Status::ok) return result;
            const auto current = self.terminal.load();
            if (current != Status::ok) return current;
            if (self.close_requested) return Status::closed;
            const auto space = self.pending.size() - self.write_size;
            if (space) {
                // This atomic observation commits ownership before concurrent
                // cancel/error. Copying that accepted prefix may then finish.
                auto expected = Status::ok;
                if (!self.terminal.compare_exchange_strong(expected, Status::ok)) return expected;
                count = std::min(bytes.size(), space);
                const auto tail = (self.write_head + self.write_size) % self.pending.size();
                const auto first = std::min(count, self.pending.size() - tail);
                std::memcpy(self.pending.data() + tail, bytes.data(), first);
                std::memcpy(self.pending.data(), bytes.data() + first, count - first);
                self.write_size += count; self.counters.write_peak = std::max(self.counters.write_peak, self.write_size);
                add(self.counters.accepted, count); self.write_retry.store(true);
                self.kick(); return Status::ok;
            }
            if (waited != Status::ok) return waited;
        }
        waited = self.write_event.wait(deadline, self.wait_token);
    }
}
StreamStats Stream::stats() const noexcept {
    auto& self = *impl_;
    platform::Lock lock;
    if (platform::Lock::acquire(self.mutex, lock) != Status::ok) return {};
    auto out = self.counters;
    out.retired = self.retired;
    out.close_requested = self.close_requested; out.close_complete = self.close_complete; out.eof = self.eof.load();
    out.receive_queued = self.size; out.write_queued = self.write_size; out.refused = self.refused.load();
    out.closing_retained = self.closing_retained.load();
    return out;
}
Status Stream::shutdown_write(Deadline deadline) noexcept {
    auto& self = *impl_;
    if (self.writer.exchange(true)) return Status::busy;
    struct Guard { std::atomic<bool>& flag; ~Guard() { flag.store(false); } } guard{self.writer};
    Status waited = Status::ok;
    for (;;) {
        {
            platform::Lock lock;
            const auto result = self.lock_queue(lock, self.write_event, deadline);
            if (result != Status::ok) return result;
            const auto cause = self.terminal.load();
            if (cause != Status::ok) return cause;
            if (self.close_complete) return Status::ok;
            if (!self.close_requested) {
                auto expected = Status::ok;
                if (!self.terminal.compare_exchange_strong(expected, Status::ok)) return expected;
                self.close_requested = true; self.write_retry.store(true); self.kick();
            }
            if (waited != Status::ok) return waited;
        }
        waited = self.write_event.wait(deadline, self.wait_token);
    }
}
}
