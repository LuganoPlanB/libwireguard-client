// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "packets.hpp"
#include "packets_bridge.h"
#include "internal/runtime.hpp"
#include "internal/packet.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/pbuf.h"
}
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <limits>
#include <new>
#include <utility>

namespace wgc {
struct Packet::Storage {
    std::unique_ptr<std::byte[]> data;
    std::size_t size{};
};
Packet::Packet() noexcept = default;
Packet::~Packet() = default;
Packet::Packet(Packet&&) noexcept = default;
Packet& Packet::operator=(Packet&&) noexcept = default;
Status Packet::copy(std::span<const std::byte> bytes, std::size_t maximum, Packet& out) noexcept {
    if (bytes.empty() || bytes.size() > maximum) { out = Packet{}; return Status::invalid_argument; }
    try {
        auto candidate = std::make_unique<Storage>();
        candidate->data = std::make_unique<std::byte[]>(bytes.size());
        candidate->size = bytes.size();
        std::memcpy(candidate->data.get(), bytes.data(), bytes.size());
        out.storage_ = std::move(candidate);
        return Status::ok;
    } catch (const std::bad_alloc&) { out = Packet{}; return Status::exhausted; }
    catch (...) { out = Packet{}; return Status::system_error; }
}
std::span<const std::byte> Packet::bytes() const noexcept {
    return storage_ ? std::span<const std::byte>{storage_->data.get(), storage_->size}
                    : std::span<const std::byte>{};
}

namespace {
constexpr std::size_t maximum_packets = 256, maximum_bytes = 1024 * 1024, maximum_mtu = 1420;
static_assert(std::atomic<std::uint64_t>::is_always_lock_free);
static_assert(std::atomic<Status>::is_always_lock_free);
void increment(std::uint64_t& value) noexcept {
    if (value != std::numeric_limits<std::uint64_t>::max()) ++value;
}
std::uint64_t add(std::uint64_t value, std::uint64_t amount) noexcept {
    return amount > std::numeric_limits<std::uint64_t>::max() - value
        ? std::numeric_limits<std::uint64_t>::max() : value + amount;
}
// Only the stack owner writes these counters. Atomic load/store lets control
// snapshots read concurrently without waiting, spinning or lost increments.
void owner_increment(std::atomic<std::uint64_t>& value) noexcept {
    value.store(add(value.load(std::memory_order_relaxed), 1), std::memory_order_relaxed);
}
// Two independently owned, fixed byte rings. No per-packet heap allocation.
struct Ring {
    std::unique_ptr<std::byte[]> data;
    std::array<std::size_t, maximum_packets> lengths{};
    std::size_t packet_cap{}, byte_cap{}, head{}, read_pos{}, write_pos{};
    PacketQueueStats stats{};
    bool push(std::span<const std::byte> bytes) noexcept {
        if (stats.packets == packet_cap || bytes.size() > byte_cap - stats.bytes) {
            increment(stats.pressure); return false;
        }
        const auto first = std::min(bytes.size(), byte_cap - write_pos);
        std::memcpy(data.get() + write_pos, bytes.data(), first);
        std::memcpy(data.get(), bytes.data() + first, bytes.size() - first);
        write_pos = (write_pos + bytes.size()) % byte_cap;
        lengths[(head + stats.packets) % packet_cap] = bytes.size();
        ++stats.packets; stats.bytes += bytes.size();
        stats.peak_packets = std::max(stats.peak_packets, stats.packets);
        stats.peak_bytes = std::max(stats.peak_bytes, stats.bytes);
        return true;
    }
    std::size_t size() const noexcept { return lengths[head]; }
    void pop(std::span<std::byte> out) noexcept {
        const auto length = size(), first = std::min(length, byte_cap - read_pos);
        if (out.size() >= length) {
            std::memcpy(out.data(), data.get() + read_pos, first);
            std::memcpy(out.data() + first, data.get(), length - first);
        }
        read_pos = (read_pos + length) % byte_cap;
        head = (head + 1) % packet_cap; --stats.packets; stats.bytes -= length;
    }
    void clear() noexcept { head = read_pos = write_pos = stats.packets = stats.bytes = 0; }
};
}
struct Packets::Impl {
    Ring tx, rx;
    platform::Mutex mutex;
    platform::Event ready;
    platform::Cancellation cancellation;
    PacketPolicy* policy{};
    PacketQueueWake wake{};
    std::size_t mtu{};
    bool closed{};
    std::atomic<Status> failure{Status::ok};
    std::atomic<std::uint64_t> output_pressure{}, output_rejected{}, input_rejected{};
    std::atomic<std::size_t> rx_pending{};
    std::atomic<bool> rx_waiter{};
    void* ops{};
    ~Impl() { wgc_packets_bridge_destroy(ops); }
    void notify() noexcept { if (wake.signal) wake.signal(wake.context); }
    struct Guard {
        Impl& owner;
        platform::Lock lock;
        bool held{};
        explicit Guard(Impl& value) noexcept : owner(value) {}
        Status acquire(bool attempt = false) noexcept {
            const auto result = attempt ? platform::Lock::try_acquire(owner.mutex, lock)
                                        : platform::Lock::acquire(owner.mutex, lock);
            held = result == Status::ok;
            return result;
        }
        ~Guard() {
            if (held) {
                lock = platform::Lock{};
                if (owner.rx_waiter.exchange(false)) owner.notify();
            }
        }
    };
    void reject_worker(bool transmit) noexcept {
        Guard lock(*this);
        if (lock.acquire() == Status::ok)
            increment((transmit ? tx : rx).stats.rejected);
    }
    void reject_owner(bool transmit) noexcept {
        owner_increment(transmit ? output_rejected : input_rejected);
    }
    void cancel() noexcept {
        {
            Guard lock(*this);
            const auto result = lock.acquire();
            if (result == Status::ok) {
                closed = true; tx.clear(); rx.clear(); rx_pending.store(0);
            } else {
                auto expected = Status::ok;
                (void)failure.compare_exchange_strong(expected, result);
            }
        }
        cancellation.request(); notify();
    }
    void fail(Status cause) noexcept {
        auto expected = Status::ok;
        (void)failure.compare_exchange_strong(expected, cause);
        cancel();
    }
    // Owner callbacks cannot wait for an engine worker, even on failure. Sticky
    // cancellation closes admission; control cancel later purges under the lock.
    void fail_nonwaiting(Status cause) noexcept {
        auto expected = Status::ok;
        (void)failure.compare_exchange_strong(expected, cause);
        cancellation.request(); notify();
    }
    static int read(void* ctx, std::uint8_t** buffers, int* sizes, int count, int offset) noexcept {
        auto& self = *static_cast<Impl*>(ctx);
        if (!buffers || !sizes || count < 1 || count > 128 || !buffers[0] ||
            offset < 0 || sizes[0] <= offset) { self.reject_worker(true); return -1; }
        for (;;) {
            {
                Guard lock(self);
                const auto result = lock.acquire();
                if (result != Status::ok) { self.fail(result); return 0; }
                if (self.closed || self.cancellation.requested()) return 0;
                if (self.tx.stats.packets != 0) {
                    const auto size = self.tx.size();
                    if (size > static_cast<std::size_t>(sizes[0] - offset)) {
                        self.tx.pop({}); increment(self.tx.stats.rejected); return -1;
                    }
                    self.tx.pop({reinterpret_cast<std::byte*>(buffers[0]) + offset, size});
                    sizes[0] = static_cast<int>(size); return 1;
                }
            }
            const auto result = self.ready.wait({std::numeric_limits<std::uint64_t>::max()}, self.cancellation);
            if (result != Status::ok) {
                if (result != Status::cancelled) self.fail(result);
                return 0;
            }
        }
    }
    static int write(void* ctx, std::uint8_t** buffers, const int* sizes, int count, int offset) noexcept {
        auto& self = *static_cast<Impl*>(ctx);
        if (!buffers || !sizes || count < 1 || count > 128 || offset < 0) { self.reject_worker(false); return -1; }
        // sizes include offset on write (unlike the read result). Validate the
        // complete batch before copying any prefix; vendor retains all buffers.
        for (int i = 0; i < count; ++i) {
            if (!buffers[i] || sizes[i] <= offset ||
                static_cast<std::size_t>(sizes[i] - offset) > self.mtu) { self.reject_worker(false); return -1; }
        }
        int accepted = 0;
        {
            Guard lock(self);
            const auto result = lock.acquire();
            if (result != Status::ok) { self.fail(result); return -1; }
            if (self.closed || self.cancellation.requested()) return -1;
            for (; accepted < count; ++accepted) {
                if (!self.rx.push({reinterpret_cast<const std::byte*>(buffers[accepted]) + offset,
                                  static_cast<std::size_t>(sizes[accepted] - offset)})) break;
            }
            self.rx.stats.dropped = add(self.rx.stats.dropped, static_cast<std::uint64_t>(count - accepted));
            self.rx_pending.store(self.rx.stats.packets);
        }
        if (accepted != 0) self.notify();
        return accepted == 0 ? -1 : accepted;
    }
    static int get_mtu(void* ctx) noexcept { return static_cast<int>(static_cast<Impl*>(ctx)->mtu); }
    static void stop(void* ctx) noexcept { static_cast<Impl*>(ctx)->cancel(); }
};
Packets::Packets() noexcept = default;
Packets::~Packets() { cancel(); }
Status Packets::initialize(const ConfigView& config, PacketPolicy& policy, PacketQueueWake wake) noexcept {
    if (impl_ || config.mtu == 0 || config.mtu > maximum_mtu || config.queue_packet_limit == 0 ||
        config.queue_packet_limit > maximum_packets || config.queue_byte_limit < config.mtu ||
        config.queue_byte_limit > maximum_bytes) return Status::invalid_argument;
    try {
        auto candidate = std::make_unique<Impl>();
        for (auto* ring : {&candidate->tx, &candidate->rx}) {
            ring->packet_cap = config.queue_packet_limit; ring->byte_cap = config.queue_byte_limit;
            ring->data = std::make_unique<std::byte[]>(ring->byte_cap);
            ring->stats.allocated_bytes = ring->byte_cap;
        }
        for (auto status : {candidate->mutex.initialize(), candidate->ready.initialize(),
                            candidate->cancellation.initialize()}) {
            if (status != Status::ok) return status;
        }
        candidate->mtu = config.mtu; candidate->policy = &policy; candidate->wake = wake;
        const wgc_packets_callbacks callbacks{Impl::read, Impl::write, Impl::get_mtu, Impl::stop};
        candidate->ops = wgc_packets_bridge_create(candidate.get(), &callbacks);
        if (!candidate->ops) return Status::exhausted;
        impl_ = std::move(candidate); return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
const void* Packets::vendor_ops() const noexcept { return impl_ ? impl_->ops : nullptr; }
Status Packets::output(const void* chain) noexcept {
    if (!impl_) return Status::closed;
    const auto* packet = static_cast<const pbuf*>(chain);
    if (!packet || packet->tot_len == 0 || packet->tot_len > impl_->mtu) {
        impl_->reject_owner(true); return Status::invalid_argument;
    }
    std::array<std::byte, maximum_mtu> bytes;
    if (pbuf_copy_partial(packet, bytes.data(), packet->tot_len, 0) != packet->tot_len) {
        impl_->reject_owner(true); return Status::invalid_argument;
    }
    const std::span<const std::byte> view{bytes.data(), packet->tot_len};
    {
        Impl::Guard lock(*impl_);
        const auto result = lock.acquire(true);
        if (result == Status::exhausted) { owner_increment(impl_->output_pressure); return result; }
        if (result != Status::ok) { impl_->fail_nonwaiting(result); return result; }
        if (impl_->closed || impl_->cancellation.requested()) return Status::closed;
        if (impl_->tx.stats.packets == impl_->tx.packet_cap ||
            view.size() > impl_->tx.byte_cap - impl_->tx.stats.bytes) {
            increment(impl_->tx.stats.pressure); return Status::exhausted;
        }
        FlowId flow;
        const auto status = impl_->policy->validate(PacketDirection::transmit, view, flow);
        if (status != Status::ok) { impl_->reject_owner(true); return status; }
        if (!impl_->tx.push(view)) return Status::exhausted;
    }
    const auto result = impl_->ready.signal();
    if (result != Status::ok) impl_->fail_nonwaiting(result);
    return result;
}
Status Packets::receive(std::span<std::byte> out, std::size_t& count) noexcept {
    count = 0;
    if (!impl_) return Status::closed;
    std::array<std::byte, maximum_mtu> bytes;
    std::size_t size;
    {
        Impl::Guard lock(*impl_);
        auto result = lock.acquire(true);
        if (result == Status::exhausted) {
            if (impl_->rx_pending.load() == 0) return Status::exhausted;
            impl_->rx_waiter.store(true);
            result = lock.acquire(true); // release-before-arm cannot lose a wake
            if (result == Status::exhausted) return Status::contended;
            impl_->rx_waiter.store(false);
        }
        if (result != Status::ok) { impl_->fail_nonwaiting(result); return result; }
        if (impl_->closed || impl_->cancellation.requested()) return Status::closed;
        if (impl_->rx.stats.packets == 0) return Status::exhausted;
        size = impl_->rx.size(); impl_->rx.pop({bytes.data(), size});
        impl_->rx_pending.store(impl_->rx.stats.packets);
    }
    FlowId flow;
    const auto result = impl_->policy->validate(PacketDirection::receive_authenticated, {bytes.data(), size}, flow);
    if (result != Status::ok) { impl_->reject_owner(false); return result; }
    if (out.size() < size) { impl_->reject_owner(false); count = size; return Status::buffer_too_small; }
    std::memcpy(out.data(), bytes.data(), size); count = size; return Status::ok;
}
PacketQueueStats Packets::stats(bool transmit) const noexcept {
    if (!impl_) return {};
    Impl::Guard lock(*impl_);
    if (lock.acquire() != Status::ok) return {};
    auto result = (transmit ? impl_->tx : impl_->rx).stats;
    result.rejected = add(result.rejected, (transmit ? impl_->output_rejected : impl_->input_rejected).load());
    if (transmit) result.pressure = add(result.pressure, impl_->output_pressure.load());
    return result;
}
void Packets::cancel() noexcept { if (impl_) impl_->cancel(); }
Status Packets::status() const noexcept { return impl_ ? impl_->failure.load() : Status::closed; }
Status Packets::ingress(Packet packet) noexcept {
    if (!impl_ || impl_->cancellation.requested()) return Status::closed;
    const auto bytes = packet.bytes();
    if (bytes.empty() || bytes.size() > impl_->mtu) return Status::invalid_argument;
    auto* data = reinterpret_cast<std::uint8_t*>(const_cast<std::byte*>(bytes.data()));
    const int size = static_cast<int>(bytes.size());
    const auto result = Impl::write(impl_.get(), &data, &size, 1, 0);
    return result == 1 ? Status::ok : impl_->cancellation.requested() ? Status::closed : Status::exhausted;
}
Status Packets::transmit(Packet packet) noexcept {
    if (!impl_ || impl_->cancellation.requested()) return Status::closed;
    const auto view = packet.bytes();
    if (view.empty() || view.size() > impl_->mtu) { impl_->reject_owner(true); return Status::invalid_argument; }
    {
        Impl::Guard lock(*impl_);
        const auto result = lock.acquire(true);
        if (result == Status::exhausted) { owner_increment(impl_->output_pressure); return result; }
        if (result != Status::ok) { impl_->fail_nonwaiting(result); return result; }
        if (impl_->closed || impl_->cancellation.requested()) return Status::closed;
        if (!impl_->tx.push(view)) return Status::exhausted;
    }
    const auto result = impl_->ready.signal();
    if (result != Status::ok) impl_->fail_nonwaiting(result);
    return result;
}
}
