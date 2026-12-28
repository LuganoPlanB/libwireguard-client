// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "dns.hpp"
#include "internal/api_boundary.hpp"
#include "internal/api_handles.hpp"
#include "internal/runtime.hpp"
#include <cstring>
#include <limits>

namespace {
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
    case Status::buffer_too_small: return WGC_TOO_LARGE;
    case Status::dns_failure: return WGC_DNS;
    default: return WGC_INTERNAL;
    }
}
}
extern "C" wgc_error wgc_resolve(wgc_tunnel* tunnel, const char* text, size_t size,
                                 uint32_t family, wgc_address* answers, size_t capacity,
                                 size_t* count, uint64_t duration) {
    if (!count) return WGC_INVALID;
    return wgc::boundary::call([&] {
        wgc::platform::Clock clock; wgc::Deadline until;
        auto result = clock.initialize();
        if (result == wgc::Status::ok) result = clock.now(until);
        if (result != wgc::Status::ok) return map(result);
        constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
        until.nanoseconds = duration > maximum - until.nanoseconds ? maximum : until.nanoseconds + duration;
        if (!tunnel || !text || !size || size > 254 || !answers || !capacity ||
            (family != WGC_IPV4 && family != WGC_IPV6)) return WGC_INVALID;
        result = tunnel->tunnel.begin_call();
        if (result != wgc::Status::ok) return map(result);
        struct Call { wgc::Tunnel& tunnel; ~Call() { tunnel.end_call(); } } call{tunnel->tunnel};
        std::array<wgc::Address, wgc::dns::maximum_answers> found{}; std::size_t used{};
        result = tunnel->tunnel.resolve_addresses({text, size},
            family == WGC_IPV4 ? wgc::AddressFamily::ipv4 : wgc::AddressFamily::ipv6, until, found, used);
        if (result != wgc::Status::ok) return map(result);
        if (used > capacity) return WGC_TOO_LARGE;
        for (std::size_t i = 0; i < used; ++i) {
            answers[i] = {};
            answers[i].family = found[i].family == wgc::AddressFamily::ipv4 ? WGC_IPV4 : WGC_IPV6;
            std::memcpy(answers[i].octets, found[i].octets.data(), 16);
        }
        *count = used; return WGC_OK;
    }, [&]() noexcept { *count = 0; });
}
extern "C" wgc_error wgc_dial_hostname(wgc_tunnel* tunnel, const char* text, size_t size,
                                       uint32_t family, uint16_t port, uint64_t duration,
                                       wgc_stream** out) {
    if (!out) return WGC_INVALID;
    return wgc::boundary::call([&] {
        wgc::platform::Clock clock; wgc::Deadline until;
        auto result = clock.initialize();
        if (result == wgc::Status::ok) result = clock.now(until);
        if (result != wgc::Status::ok) return map(result);
        constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
        until.nanoseconds = duration > maximum - until.nanoseconds ? maximum : until.nanoseconds + duration;
        if (!tunnel || !text || !size || size > 254 || !port ||
            (family != WGC_IPV4 && family != WGC_IPV6)) return WGC_INVALID;
        auto next = std::make_unique<wgc_stream>();
        std::memcpy(next->requested_name.data(), text, size); next->requested_name_size = size;
        result = tunnel->tunnel.begin_call();
        if (result != wgc::Status::ok) return map(result);
        struct Call { wgc::Tunnel& tunnel; ~Call() { tunnel.end_call(); } } call{tunnel->tunnel};
        std::array<wgc::Address, wgc::dns::maximum_answers> found{}; std::size_t used{};
        result = tunnel->tunnel.resolve_addresses({next->requested_name.data(), size},
            family == WGC_IPV4 ? wgc::AddressFamily::ipv4 : wgc::AddressFamily::ipv6, until, found, used);
        if (result != wgc::Status::ok) return map(result);
        for (std::size_t i = 0; i < used; ++i) {
            // Existing numeric admission checks this candidate again, and the
            // netif checks every actual packet. Lookup does not grant permission.
            result = tunnel->tunnel.dial_stream({found[i], port}, until, next->stream);
            if (result != wgc::Status::ok) return map(result);
            Call attempt{tunnel->tunnel};
            result = next->stream->connected(until);
            if (result == wgc::Status::ok) {
                tunnel->references.fetch_add(1); next->parent = tunnel;
                *out = next.release(); return WGC_OK;
            }
            (void)next->stream->cancel(); next->stream.reset();
            if (result != wgc::Status::reset) return map(result);
        }
        return map(result);
    }, [&]() noexcept { *out = nullptr; });
}
extern "C" wgc_error wgc_stream_server_name(const wgc_stream* stream, const char** name, size_t* size) {
    if (!name || !size) { if (name) *name = nullptr; if (size) *size = 0; return WGC_INVALID; }
    return wgc::boundary::call([&] {
        if (!stream) return WGC_INVALID;
        if (stream->requested_name_size) {
            *name = stream->requested_name.data(); *size = stream->requested_name_size;
        }
        return WGC_OK;
    }, [&]() noexcept { *name = nullptr; *size = 0; });
}
