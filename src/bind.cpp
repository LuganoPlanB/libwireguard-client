// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "bind.hpp"
#include "bind_bridge.h"
#include <algorithm>
#include <atomic>
#include <limits>
#include <new>

namespace wgc {
struct Bind::Impl {
    platform::Udp socket;
    platform::Cancellation cancellation;
    platform::Mutex send_mutex;
    Endpoint peer;
    void* ops{};
    std::atomic<Status> failure{Status::ok};
    ~Impl() { wgc_bind_bridge_destroy(ops); }
    void fail(Status cause) noexcept {
        Status expected = Status::ok;
        (void)failure.compare_exchange_strong(expected, cause);
        cancellation.request(); // Permanent failures close admission and wake RX.
    }
    static int opened(void* ctx, std::uint16_t requested) noexcept {
        auto& self = *static_cast<Impl*>(ctx);
        std::uint16_t port{};
        if (requested || self.cancellation.requested() || self.socket.local_port(port) != Status::ok) return -1;
        return port;
    }
    static void cancelled(void* ctx) noexcept { static_cast<Impl*>(ctx)->cancellation.request(); }
    static void closed(void* ctx) noexcept {
        auto& self = *static_cast<Impl*>(ctx);
        self.cancellation.request(); self.socket.close();
    }
    static int sent(void* ctx, std::uint8_t** buffers, int* sizes, int count,
                    const wgc_bind_endpoint* destination) noexcept {
        auto& self = *static_cast<Impl*>(ctx);
        if (!destination || !buffers || !sizes || count <= 0 || count > WGC_BIND_MAX_TX_BATCH) return -1;
        const auto family = self.peer.address.family == AddressFamily::ipv4 ? 4 : 6;
        if (destination->family != family || destination->port != self.peer.port ||
            !std::equal(self.peer.address.octets.begin(), self.peer.address.octets.end(),
                reinterpret_cast<const std::byte*>(destination->address))) return -1;
        // Validate the entire borrowed request before any irreversible UDP send.
        for (int i = 0; i < count; ++i)
            if (!buffers[i] || sizes[i] <= 0 || sizes[i] > static_cast<int>(platform::maximum_datagram)) return -1;
        platform::Lock lock;
        const auto acquired = platform::Lock::acquire(self.send_mutex, lock);
        if (acquired != Status::ok) { self.fail(acquired); return -1; }
        for (int i = 0; i < count; ++i) {
            if (self.cancellation.requested()) return -1;
            const auto result = self.socket.send({reinterpret_cast<const std::byte*>(buffers[i]), static_cast<std::size_t>(sizes[i])});
            if (result != Status::ok) {
                // Earlier datagrams may already have left; never retry the batch.
                // Pressure is ordinary UDP loss; a permanent error stops admission.
                if (result != Status::exhausted) self.fail(result);
                return -1;
            }
        }
        return 0;
    }
    static int received(void* ctx, std::uint8_t** buffers, int* sizes, int count,
                        wgc_bind_endpoint* source) noexcept {
        auto& self = *static_cast<Impl*>(ctx);
        if (!buffers || !sizes || !source || count != 1 || !buffers[0] || sizes[0] <= 0) return -1;
        for (;;) {
            std::size_t size{};
            const auto result = self.socket.receive({reinterpret_cast<std::byte*>(buffers[0]), static_cast<std::size_t>(sizes[0])},
                size, {std::numeric_limits<std::uint64_t>::max()}, self.cancellation);
            // Retry only explicit consumed-frame results. Native EINVAL from
            // receive, poll or clock is a failed call, not a dropped datagram.
            if (result == Status::buffer_too_small || result == Status::invalid_datagram) continue;
            if (result != Status::ok) {
                if (result != Status::cancelled) self.fail(result);
                sizes[0] = 0;
                return -1;
            }
            sizes[0] = static_cast<int>(size);
            *source = {};
            source->family = self.peer.address.family == AddressFamily::ipv4 ? 4 : 6;
            source->port = self.peer.port;
            std::copy(self.peer.address.octets.begin(), self.peer.address.octets.end(), reinterpret_cast<std::byte*>(source->address));
            return 1;
        }
    }
};
Bind::Bind() noexcept = default;
Bind::~Bind() = default;
Status Bind::open(Endpoint peer) noexcept {
    if (impl_) return Status::invalid_argument;
    auto next = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!next) return Status::exhausted;
    next->peer = peer;
    auto result = next->cancellation.initialize();
    if (result != Status::ok) return result;
    result = next->send_mutex.initialize();
    if (result != Status::ok) return result;
    result = next->socket.open(peer);
    if (result != Status::ok) return result;
    const wgc_bind_callbacks callbacks{Impl::opened, Impl::closed, Impl::sent, Impl::received, Impl::cancelled};
    next->ops = wgc_bind_bridge_create(next.get(), &callbacks);
    if (!next->ops) return Status::exhausted;
    impl_ = std::move(next);
    return Status::ok;
}
const void* Bind::vendor_ops() const noexcept { return impl_ ? impl_->ops : nullptr; }
Status Bind::status() const noexcept { return impl_ ? impl_->failure.load() : Status::closed; }
void Bind::cancel() noexcept { if (impl_) impl_->cancellation.request(); }
void Bind::close() noexcept { if (impl_) impl_->cancellation.request(); impl_.reset(); }
}
