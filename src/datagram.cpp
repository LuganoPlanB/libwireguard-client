// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "datagram.hpp"
#include "internal/policy.hpp"
#include "internal/runtime.hpp"
#include "packet_validation.hpp"
#include "vendor_prefix.h"
#include "internal/lwip_address.hpp"
extern "C" {
#include "lwip/udp.h"
}
#include <algorithm>
#include <array>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace wgc {
namespace {
constexpr auto infinity = std::numeric_limits<std::uint64_t>::max();
Deadline retry(Deadline now) noexcept {
    return {now.nanoseconds > infinity - 1000000 ? infinity : now.nanoseconds + 1000000};
}
Status failure(err_t code) noexcept {
    return code == ERR_MEM || code == ERR_BUF ? Status::exhausted :
        code == ERR_RTE ? Status::denied : Status::system_error;
}
struct Direction {
    std::atomic<bool>& flag;
    ~Direction() { flag.store(false); }
};
void add(std::atomic<std::uint64_t>& counter, std::uint64_t amount = 1) noexcept {
    auto old = counter.load();
    while (!counter.compare_exchange_weak(old, amount > infinity - old ? infinity : old + amount)) {}
}
void peak(std::atomic<std::uint64_t>& counter, std::uint64_t value) noexcept {
    auto old = counter.load();
    while (old < value && !counter.compare_exchange_weak(old, value)) {}
}
struct QueueBudget {
    // Both limits are reserved together, so no partial byte/message charge can
    // leak or temporarily exceed either cap under simultaneous callers.
    static constexpr std::uint64_t one = std::uint64_t{1} << 32;
    std::atomic<std::uint64_t> occupancy{}, peak_messages{}, peak_bytes{};
    bool reserve(std::size_t size) noexcept {
        auto old = occupancy.load();
        for (unsigned attempt = 0; attempt < 32; ++attempt) {
            if ((old >> 32) >= datagram_total_message_limit || size > datagram_total_byte_limit - (old & 0xffffffffU)) return false;
            const auto next = old + one + size;
            if (occupancy.compare_exchange_weak(old, next)) {
                peak(peak_messages, next >> 32); peak(peak_bytes, next & 0xffffffffU); return true;
            }
        }
        return false;
    }
    void release(std::size_t size) noexcept { occupancy.fetch_sub(one + size); }
};
struct Budgets {
    QueueBudget receive, write;
    std::atomic<std::uint64_t> dropped{}, send_pressure{};
};
}
struct Datagram::Impl {
    struct Message {
        std::array<std::byte, datagram_payload_capacity> bytes{};
        std::size_t size{};
        Endpoint source{};
    };
    struct ReceivedMessage : Message {
        // 0 empty, 1 published, 2 held by reader. Teardown can purge a published
        // slot or leave a claimed slot to its reader, without releasing twice.
        std::atomic<unsigned> ready{};
    };
    platform::Mutex mutex;
    platform::Event ready_event, read_event, write_event;
    platform::Cancellation token;
    platform::Clock clock;
    std::atomic<Status> terminal{Status::ok}, opening{Status::busy};
    std::atomic<bool> reader{}, writer{};
    Endpoint destination{};
    std::size_t limit{};
    std::array<ReceivedMessage, datagram_queue_limit> received{};
    std::array<Message, datagram_queue_limit> pending{};
    std::size_t read_head{}, read_tail{}, write_head{}, write_size{};
    // PCB and permission are owner-only. Queue mutex pins wake/context lifetime.
    udp_pcb* pcb{};
    PacketPolicy* policy{};
    FlowId permission{};
    bool started{};
    std::atomic<bool> retired{};
    std::atomic<std::uint16_t> local_port{};
    Budgets* budgets{}; // parent call admission pins manager through IO settlement
    std::atomic<std::uint64_t> rx{}, consumed{}, dropped{}, stale{}, accepted{}, submitted{}, send_pressure{}, stack_pressure{},
        rx_messages{}, rx_bytes{}, rx_peak{}, tx_messages{}, tx_bytes{}, tx_peak{};
    void (*wake)(void*) noexcept{};
    void* context{};
    // Immutable wake copy used only while a resolver holds parent admission.
    // Ordinary retained handles use the mutex-protected detachable pair above.
    void (*admitted_wake)(void*) noexcept{};
    void* admitted_context{};
    void fail(Status cause) noexcept {
        auto expected = Status::ok;
        (void)terminal.compare_exchange_strong(expected, cause);
        token.request();
        (void)ready_event.signal(); (void)read_event.signal(); (void)write_event.signal();
    }
    void signal(platform::Event& event) noexcept {
        const auto result = event.signal();
        if (result != Status::ok) fail(result);
    }
    void kick() noexcept { if (wake) wake(context); }
    Status lock(platform::Lock& out, platform::Event& event, Deadline deadline) noexcept {
        for (;;) {
            const auto cause = terminal.load();
            if (cause != Status::ok) return cause;
            const auto result = platform::Lock::try_acquire(mutex, out);
            if (result != Status::exhausted) return result;
            Deadline now;
            const auto sampled = clock.now(now);
            if (sampled != Status::ok) return sampled;
            if (now.nanoseconds >= deadline.nanoseconds) return Status::timed_out;
            const auto waited = event.wait({std::min(deadline.nanoseconds, retry(now).nanoseconds)}, token);
            if (waited != Status::ok && waited != Status::timed_out)
                return terminal.load() == Status::ok ? waited : terminal.load();
        }
    }
    static void receive(void* context, udp_pcb* pcb, pbuf* packet, const ip_addr_t* source, u16_t port) noexcept {
        auto& self = *static_cast<Impl*>(context);
        if (!packet) return;
        if (self.pcb != pcb || self.terminal.load() != Status::ok) {
            // A retained terminal context may outlive its old manager. Reject
            // before touching that manager, including after PCB-address reuse.
            add(self.stale); pbuf_free(packet); return;
        }
        bool delivered = false;
        const auto expected_source = stack_address(self.destination.address);
        if (source && ip_addr_cmp(source, &expected_source) &&
            port == self.destination.port &&
            packet->tot_len <= self.limit) {
            auto& message = self.received[self.read_tail];
            if (message.ready.load() == 0 && self.budgets->receive.reserve(packet->tot_len)) {
                if (pbuf_copy_partial(packet, message.bytes.data(), packet->tot_len, 0) == packet->tot_len) {
                    message.size = packet->tot_len; message.source = self.destination;
                    peak(self.rx_peak, self.rx_messages.fetch_add(1) + 1); self.rx_bytes.fetch_add(message.size); add(self.rx);
                    message.ready.store(1);
                    self.read_tail = (self.read_tail + 1) % self.received.size();
                    self.signal(self.read_event); delivered = true;
                } else self.budgets->receive.release(packet->tot_len);
            }
        }
        if (!delivered) { add(self.dropped); add(self.budgets->dropped); }
        pbuf_free(packet); // UDP transfers ownership, including empty messages.
    }
    void detach() noexcept {
        if (pcb) { udp_recv(pcb, nullptr, nullptr); udp_remove(std::exchange(pcb, nullptr)); }
        if (permission.value) { (void)policy->retire_flow(permission); permission = {}; }
        for (auto& message : received) {
            unsigned ready = 1;
            if (message.ready.compare_exchange_strong(ready, 0)) {
                budgets->receive.release(message.size); rx_messages.fetch_sub(1); rx_bytes.fetch_sub(message.size);
            }
        }
        while (write_size) {
            const auto size = pending[write_head].size;
            budgets->write.release(size); tx_messages.fetch_sub(1); tx_bytes.fetch_sub(size);
            write_head = (write_head + 1) % pending.size(); --write_size;
        }
        wake = nullptr; context = nullptr; retired.store(true);
    }
};
struct Datagrams::Impl {
    ConfigView config;
    PacketPolicy* policy{};
    platform::Mutex mutex;
    std::array<std::shared_ptr<Datagram>, datagram_limit> slots{};
    void (*wake)(void*) noexcept{};
    void* context{};
    bool stopped{};
    // Never wrap/reuse a UDP source port within this generation. This prevents
    // old UDP replies from becoming current merely because a PCB was recycled.
    std::uint32_t next_port{49152};
    Budgets budgets;
};
Datagram::Datagram(std::unique_ptr<Impl> state) noexcept : impl_(std::move(state)) {}
Datagram::~Datagram() = default;
Datagrams::Datagrams() noexcept = default;
Datagrams::~Datagrams() = default;
Status Datagrams::initialize(const ConfigView& config, PacketPolicy& policy, void (*wake)(void*) noexcept, void* context) noexcept {
    try {
        auto state = std::make_unique<Impl>(); state->config = config; state->policy = &policy;
        state->wake = wake; state->context = context;
        const auto result = state->mutex.initialize();
        if (result != Status::ok) return result;
        impl_ = std::move(state); return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Status Datagrams::open(Endpoint destination, std::shared_ptr<Datagram>& out, const std::atomic<Status>& interrupted,
                       bool wait_for_slot) noexcept {
    out.reset();
    if (!impl_) return Status::closed;
    try {
        platform::Lock lock;
        const auto locked = wait_for_slot ? platform::Lock::acquire(impl_->mutex, lock) :
                                           platform::Lock::try_acquire(impl_->mutex, lock);
        if (!wait_for_slot && locked == Status::exhausted) return Status::contended;
        if (locked != Status::ok) return locked;
        if (interrupted.load() != Status::ok) return interrupted.load();
        if (impl_->stopped) return Status::closed;
        if (!destination.port) return Status::invalid_argument;
        if (check_destination(destination.address, impl_->config) != Status::ok) return Status::denied;
        for (auto& held : impl_->slots)
            if (held && held.use_count() == 1 && held->impl_->retired.load()) held.reset();
        auto slot = std::find(impl_->slots.begin(), impl_->slots.end(), nullptr);
        if (slot == impl_->slots.end()) return Status::exhausted;
        auto state = std::make_unique<Datagram::Impl>();
        for (auto result : {state->mutex.initialize(), state->ready_event.initialize(), state->read_event.initialize(),
                            state->write_event.initialize(), state->token.initialize(), state->clock.initialize()})
            if (result != Status::ok) return result;
        state->destination = destination;
        state->limit = datagram_payload_limit(destination.address.family, impl_->config.mtu);
        state->policy = impl_->policy; state->wake = impl_->wake; state->context = impl_->context;
        state->admitted_wake = impl_->wake; state->admitted_context = impl_->context;
        state->budgets = &impl_->budgets;
        auto flow = std::make_shared<Datagram>(std::move(state));
        *slot = flow; out = std::move(flow); impl_->wake(impl_->context); return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Status Datagram::opened() noexcept {
    return opened({infinity});
}
Status Datagram::opened(Deadline deadline) noexcept {
    for (;;) {
        const auto cause = impl_->terminal.load();
        if (cause != Status::ok) return cause;
        if (impl_->opening.load() == Status::ok) return Status::ok;
        const auto result = impl_->ready_event.wait(deadline, impl_->token);
        if (result != Status::ok) return impl_->terminal.load() == Status::ok ? result : impl_->terminal.load();
    }
}
Status Datagram::send(std::span<const std::byte> bytes, Deadline deadline) noexcept {
    if (impl_->writer.exchange(true)) return Status::busy;
    Direction direction{impl_->writer};
    if (bytes.size() > impl_->limit) return Status::buffer_too_small;
    bool pressure_noted = false;
    for (;;) {
        platform::Lock lock;
        const auto locked = impl_->lock(lock, impl_->write_event, deadline);
        if (locked != Status::ok) {
            if (locked == Status::timed_out && !pressure_noted) { add(impl_->send_pressure); add(impl_->budgets->send_pressure); }
            return locked;
        }
        auto expected = Status::ok;
        if (!impl_->terminal.compare_exchange_strong(expected, Status::ok)) return expected;
        if (impl_->write_size < impl_->pending.size() && impl_->budgets->write.reserve(bytes.size())) {
            expected = Status::ok;
            if (!impl_->terminal.compare_exchange_strong(expected, Status::ok)) {
                impl_->budgets->write.release(bytes.size()); return expected;
            }
            auto& message = impl_->pending[(impl_->write_head + impl_->write_size) % impl_->pending.size()];
            if (!bytes.empty()) std::memcpy(message.bytes.data(), bytes.data(), bytes.size());
            message.size = bytes.size(); ++impl_->write_size;
            add(impl_->accepted); peak(impl_->tx_peak, impl_->tx_messages.fetch_add(1) + 1); impl_->tx_bytes.fetch_add(bytes.size());
            impl_->kick(); return Status::ok;
        }
        if (!pressure_noted) { add(impl_->send_pressure); add(impl_->budgets->send_pressure); pressure_noted = true; }
        Deadline now;
        const auto sampled = impl_->clock.now(now);
        if (sampled != Status::ok) return sampled;
        if (now.nanoseconds >= deadline.nanoseconds) return Status::timed_out;
        lock = {};
        // A release on another flow can free global quota. A bounded retry
        // observes it without cross-flow event ownership or a permanent tick.
        const auto waited = impl_->write_event.wait({std::min(deadline.nanoseconds, retry(now).nanoseconds)}, impl_->token);
        if (waited != Status::ok && waited != Status::timed_out)
            return impl_->terminal.load() == Status::ok ? waited : impl_->terminal.load();
    }
}
Status Datagram::receive(std::span<std::byte> bytes, std::size_t& count, Endpoint& source, Deadline deadline) noexcept {
    count = 0; source = {};
    if (impl_->reader.exchange(true)) return Status::busy;
    Direction direction{impl_->reader};
    for (;;) {
        auto expected = Status::ok;
        if (!impl_->terminal.compare_exchange_strong(expected, Status::ok)) return expected;
        auto& message = impl_->received[impl_->read_head];
        unsigned ready = 1;
        if (message.ready.compare_exchange_strong(ready, 2)) {
            expected = Status::ok;
            if (!impl_->terminal.compare_exchange_strong(expected, Status::ok)) {
                impl_->budgets->receive.release(message.size); impl_->rx_messages.fetch_sub(1); impl_->rx_bytes.fetch_sub(message.size);
                message.ready.store(0); impl_->read_head = (impl_->read_head + 1) % impl_->received.size(); return expected;
            }
            count = message.size;
            const bool short_buffer = message.size > bytes.size();
            if (!short_buffer) {
                if (message.size) std::memcpy(bytes.data(), message.bytes.data(), message.size);
                source = message.source;
            }
            impl_->budgets->receive.release(message.size); impl_->rx_messages.fetch_sub(1); impl_->rx_bytes.fetch_sub(message.size); add(impl_->consumed);
            message.ready.store(0);
            impl_->read_head = (impl_->read_head + 1) % impl_->received.size();
            return short_buffer ? Status::buffer_too_small : Status::ok;
        }
        Deadline now;
        const auto sampled = impl_->clock.now(now);
        if (sampled != Status::ok) return sampled;
        if (now.nanoseconds >= deadline.nanoseconds) return Status::timed_out;
        const auto waited = impl_->read_event.wait(deadline, impl_->token);
        if (waited != Status::ok && waited != Status::timed_out)
            return impl_->terminal.load() == Status::ok ? waited : impl_->terminal.load();
    }
}
Status Datagram::cancel() noexcept {
    impl_->fail(Status::cancelled);
    platform::Lock lock;
    const auto result = platform::Lock::acquire(impl_->mutex, lock);
    if (result == Status::ok) impl_->kick();
    return result;
}
void Datagram::abandon() noexcept {
    impl_->fail(Status::cancelled);
    if (impl_->admitted_wake) impl_->admitted_wake(impl_->admitted_context);
    // Parent admission pins the immutable wake context through this request,
    // independently of the owner's queue lock and detachable callback pair.
}
Deadline Datagrams::drive(Deadline now) noexcept {
    Deadline next{infinity};
    if (!impl_) return next;
    platform::Lock slots;
    if (platform::Lock::try_acquire(impl_->mutex, slots) != Status::ok) return retry(now);
    for (auto& slot : impl_->slots) {
        if (!slot) continue;
        auto& self = *slot->impl_;
        platform::Lock lock;
        if (platform::Lock::try_acquire(self.mutex, lock) != Status::ok) { next = retry(now); continue; }
        if (self.terminal.load() != Status::ok) {
            if (!self.retired.load()) self.detach();
            if (slot.use_count() == 1) { lock = {}; slot.reset(); }
            continue;
        }
        if (!self.started) {
            if (impl_->next_port > 65535) { self.fail(Status::exhausted); next = now; continue; }
            const auto* assigned = local_address(impl_->config, self.destination.address.family);
            if (!assigned) { self.fail(Status::denied); next = now; continue; }
            const auto local = stack_address(*assigned), remote = stack_address(self.destination.address);
            self.started = true; self.pcb = udp_new_ip_type(IP_GET_TYPE(&local));
            if (!self.pcb) { self.fail(Status::exhausted); next = now; continue; }
            auto error = udp_bind(self.pcb, &local, static_cast<u16_t>(impl_->next_port++));
            if (error == ERR_OK) self.local_port.store(self.pcb->local_port);
            if (error == ERR_OK) error = impl_->policy->permit_flow(InnerProtocol::udp,
                {*assigned, self.pcb->local_port}, self.destination, self.permission) == Status::ok ? err_t{ERR_OK} : err_t{ERR_RTE};
            if (error == ERR_OK) error = udp_connect(self.pcb, &remote, self.destination.port);
            if (error != ERR_OK) { self.fail(failure(error)); next = now; continue; }
            udp_recv(self.pcb, Datagram::Impl::receive, &self);
            self.opening.store(Status::ok); self.signal(self.ready_event);
        }
        if (self.write_size) {
            auto& message = self.pending[self.write_head];
            auto* packet = pbuf_alloc(PBUF_TRANSPORT, static_cast<u16_t>(message.size), PBUF_RAM);
            if (!packet) { add(self.stack_pressure); next = retry(now); continue; }
            auto error = pbuf_take(packet, message.bytes.data(), static_cast<u16_t>(message.size));
            if (error == ERR_OK) error = udp_send(self.pcb, packet);
            pbuf_free(packet);
            if (error == ERR_MEM || error == ERR_BUF) { add(self.stack_pressure); next = retry(now); continue; }
            if (error != ERR_OK) { self.fail(failure(error)); next = now; continue; }
            self.budgets->write.release(message.size); self.tx_messages.fetch_sub(1); self.tx_bytes.fetch_sub(message.size); add(self.submitted);
            self.write_head = (self.write_head + 1) % self.pending.size(); --self.write_size;
            self.signal(self.write_event);
            if (self.write_size) next = now;
        }
    }
    return next;
}
void Datagrams::cancel() noexcept {
    if (!impl_) return;
    platform::Lock slots;
    if (platform::Lock::acquire(impl_->mutex, slots) != Status::ok) return;
    for (auto& slot : impl_->slots) if (slot) slot->impl_->fail(Status::cancelled);
    impl_->wake(impl_->context);
}
void Datagrams::stop(Status cause) noexcept {
    if (!impl_) return;
    platform::Lock slots;
    if (platform::Lock::acquire(impl_->mutex, slots) != Status::ok) return;
    impl_->stopped = true;
    for (auto& slot : impl_->slots) if (slot) {
        auto& self = *slot->impl_; self.fail(cause);
        platform::Lock lock;
        if (platform::Lock::acquire(self.mutex, lock) == Status::ok) self.detach();
    }
}
DatagramStats Datagram::stats() const noexcept {
    auto& s = *impl_;
    return {s.retired.load(), s.local_port.load(), s.rx.load(), s.consumed.load(), s.dropped.load(), s.stale.load(),
        s.accepted.load(), s.submitted.load(), s.send_pressure.load(), s.stack_pressure.load(), s.rx_messages.load(), s.rx_bytes.load(),
        s.rx_peak.load(), s.tx_messages.load(), s.tx_bytes.load(), s.tx_peak.load()};
}
DatagramQueueStats Datagrams::stats() const noexcept {
    if (!impl_) return {};
    const auto& b = impl_->budgets;
    const auto rx = b.receive.occupancy.load(), tx = b.write.occupancy.load();
    return {rx >> 32, rx & 0xffffffffU, b.receive.peak_messages.load(), b.receive.peak_bytes.load(),
        tx >> 32, tx & 0xffffffffU, b.write.peak_messages.load(), b.write.peak_bytes.load(), b.dropped.load(), b.send_pressure.load()};
}
}
