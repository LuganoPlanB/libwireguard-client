// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "internal/api_boundary.hpp"
#include "internal/api_handles.hpp"
#include "internal/runtime.hpp"
#include "stream.hpp"
#include <cstring>
#include <limits>

wgc_stream::~wgc_stream() {
    if (stream) (void)stream->cancel();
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
    case Status::reset: return WGC_RESET;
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
extern "C" wgc_error wgc_dial(wgc_tunnel* tunnel, const wgc_endpoint* endpoint, uint64_t timeout, wgc_stream** out) {
    if (!out) return WGC_INVALID;
    return wgc::boundary::call([&] {
        wgc::Deadline until;
        const auto timed = deadline(timeout, until);
        if (timed != wgc::Status::ok) return map(timed);
        if (!tunnel || !endpoint || endpoint->reserved || !endpoint->port) return WGC_INVALID;
        if (endpoint->address.family != WGC_IPV4 && endpoint->address.family != WGC_IPV6) return WGC_INVALID;
        wgc::Endpoint remote;
        remote.address.family = endpoint->address.family == WGC_IPV4 ? wgc::AddressFamily::ipv4 : wgc::AddressFamily::ipv6;
        std::memcpy(remote.address.octets.data(), endpoint->address.octets, 16); remote.port = endpoint->port;
        auto next = std::make_unique<wgc_stream>();
        auto result = tunnel->tunnel.dial_stream(remote, until, next->stream);
        Call call{result == wgc::Status::ok ? tunnel : nullptr};
        if (result == wgc::Status::ok) result = next->stream->connected(until);
        if (result != wgc::Status::ok) return map(result);
        tunnel->references.fetch_add(1); next->parent = tunnel;
        *out = next.release(); return WGC_OK;
    }, [&]() noexcept { *out = nullptr; });
}
extern "C" wgc_error wgc_read(wgc_stream* stream, void* bytes, size_t capacity, size_t* count, uint64_t timeout) {
    if (!count) return WGC_INVALID;
    return wgc::boundary::call([&] {
        wgc::Deadline until;
        const auto timed = deadline(timeout, until);
        if (timed != wgc::Status::ok) return map(timed);
        if (!stream || !bytes || !capacity) return WGC_INVALID;
        const auto admitted = stream->parent->tunnel.begin_call();
        if (admitted != wgc::Status::ok) return map(admitted);
        Call call{stream->parent};
        return map(stream->stream->read({static_cast<std::byte*>(bytes), capacity}, *count, until));
    }, [&]() noexcept { *count = 0; });
}
extern "C" wgc_error wgc_write(wgc_stream* stream, const void* bytes, size_t size, size_t* count, uint64_t timeout) {
    if (!count) return WGC_INVALID;
    return wgc::boundary::call([&] {
        wgc::Deadline until;
        const auto timed = deadline(timeout, until);
        if (timed != wgc::Status::ok) return map(timed);
        if (!stream || !bytes || !size) return WGC_INVALID;
        const auto admitted = stream->parent->tunnel.begin_call();
        if (admitted != wgc::Status::ok) return map(admitted);
        Call call{stream->parent};
        return map(stream->stream->write({static_cast<const std::byte*>(bytes), size}, *count, until));
    }, [&]() noexcept { *count = 0; });
}
extern "C" wgc_error wgc_stream_cancel(wgc_stream* stream) {
    return wgc::boundary::call([&] { return stream ? map(stream->stream->cancel()) : WGC_INVALID; }, []() noexcept {});
}
extern "C" wgc_error wgc_shutdown_write(wgc_stream* stream, uint64_t timeout) {
    return wgc::boundary::call([&] {
        wgc::Deadline until;
        const auto timed = deadline(timeout, until);
        if (timed != wgc::Status::ok) return map(timed);
        if (!stream) return WGC_INVALID;
        const auto admitted = stream->parent->tunnel.begin_call();
        if (admitted != wgc::Status::ok) return map(admitted);
        Call call{stream->parent};
        return map(stream->stream->shutdown_write(until));
    }, []() noexcept {});
}
extern "C" void wgc_stream_release(wgc_stream* stream) { delete stream; }
