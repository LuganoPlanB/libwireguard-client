// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/api_boundary.hpp"
#include "internal/api_handles.hpp"
#include "internal/runtime.hpp"
#include <cstring>
#include <limits>

wgc_datagram::~wgc_datagram() {
    if (flow) (void)flow->cancel();
    wgc_tunnel_drop(parent);
}
namespace {
struct Call {
    wgc_tunnel* parent{};
    ~Call() { if (parent) parent->tunnel.end_call(); }
};
wgc_error map(wgc::Status value) noexcept {
    using wgc::Status;
    switch (value) {
    case Status::ok: return WGC_OK;
    case Status::invalid_argument: return WGC_INVALID;
    case Status::denied: return WGC_DENIED;
    case Status::busy: return WGC_BUSY;
    case Status::unsupported: return WGC_UNSUPPORTED;
    case Status::exhausted: case Status::contended: return WGC_RESOURCE;
    case Status::timed_out: return WGC_TIMEOUT;
    case Status::cancelled: return WGC_CANCELED;
    case Status::closed: return WGC_CLOSED;
    case Status::buffer_too_small: return WGC_TOO_LARGE;
    default: return WGC_INTERNAL;
    }
}
wgc::Status deadline(std::uint64_t duration, wgc::Deadline& out) noexcept {
    wgc::platform::Clock clock;
    auto result = clock.initialize();
    if (result != wgc::Status::ok) return result;
    result = clock.now(out);
    if (result == wgc::Status::ok) {
        constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
        out.nanoseconds = duration > maximum - out.nanoseconds ? maximum : out.nanoseconds + duration;
    }
    return result;
}
}
extern "C" wgc_error wgc_udp_open(wgc_tunnel* tunnel, const wgc_endpoint* endpoint, wgc_datagram** out) {
    if (!out) return WGC_INVALID;
    return wgc::boundary::call([&] {
        if (!tunnel || !endpoint || endpoint->reserved || !endpoint->port) return WGC_INVALID;
        if (endpoint->address.family != WGC_IPV4 && endpoint->address.family != WGC_IPV6) return WGC_INVALID;
        wgc::Endpoint remote;
        remote.address.family = endpoint->address.family == WGC_IPV4 ? wgc::AddressFamily::ipv4 : wgc::AddressFamily::ipv6;
        std::memcpy(remote.address.octets.data(), endpoint->address.octets, 16); remote.port = endpoint->port;
        auto next = std::make_unique<wgc_datagram>();
        auto result = tunnel->tunnel.open_datagram(remote, next->flow);
        Call call{result == wgc::Status::ok ? tunnel : nullptr};
        if (result == wgc::Status::ok) result = next->flow->opened();
        if (result != wgc::Status::ok) return map(result);
        tunnel->references.fetch_add(1); next->parent = tunnel;
        *out = next.release(); return WGC_OK;
    }, [&]() noexcept { *out = nullptr; });
}
extern "C" wgc_error wgc_udp_send(wgc_datagram* flow, const void* bytes, size_t size, uint64_t timeout) {
    return wgc::boundary::call([&] {
        wgc::Deadline until;
        const auto timed = deadline(timeout, until);
        if (timed != wgc::Status::ok) return map(timed);
        if (!flow || (!bytes && size)) return WGC_INVALID;
        const auto admitted = flow->parent->tunnel.begin_call();
        if (admitted != wgc::Status::ok) return map(admitted);
        Call call{flow->parent};
        const auto result = flow->flow->send({static_cast<const std::byte*>(bytes), size}, until);
        return result == wgc::Status::timed_out && timeout == 0 ? WGC_RESOURCE : map(result);
    }, []() noexcept {});
}
extern "C" wgc_error wgc_udp_recv(wgc_datagram* flow, void* bytes, size_t capacity, size_t* count,
                                  wgc_endpoint* source, uint64_t timeout) {
    if (!count || !source) { if (count) *count = 0; if (source) *source = {}; return WGC_INVALID; }
    std::size_t required{};
    const auto error = wgc::boundary::call([&] {
        wgc::Deadline until;
        const auto timed = deadline(timeout, until);
        if (timed != wgc::Status::ok) return map(timed);
        if (!flow || (!bytes && capacity)) return WGC_INVALID;
        const auto admitted = flow->parent->tunnel.begin_call();
        if (admitted != wgc::Status::ok) return map(admitted);
        Call call{flow->parent};
        wgc::Endpoint remote;
        const auto result = flow->flow->receive({static_cast<std::byte*>(bytes), capacity}, *count, remote, until);
        if (result == wgc::Status::buffer_too_small) required = *count;
        if (result == wgc::Status::ok) {
            source->address.family = remote.address.family == wgc::AddressFamily::ipv4 ? WGC_IPV4 : WGC_IPV6;
            std::memcpy(source->address.octets, remote.address.octets.data(), 16); source->port = remote.port;
        }
        return map(result);
    }, [&]() noexcept { *count = 0; *source = {}; });
    if (error == WGC_TOO_LARGE) *count = required;
    return error;
}
extern "C" wgc_error wgc_udp_cancel(wgc_datagram* flow) {
    return wgc::boundary::call([&] { return flow ? map(flow->flow->cancel()) : WGC_INVALID; }, []() noexcept {});
}
extern "C" void wgc_udp_release(wgc_datagram* flow) { delete flow; }
