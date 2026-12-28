// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network.hpp"
#include <chrono>

namespace portable_client {
namespace {
class Budget {
    using Clock = std::chrono::steady_clock;
    Clock::time_point started_ = Clock::now();
    std::uint64_t duration_;
public:
    explicit Budget(std::uint64_t duration) noexcept : duration_(duration) {}
    std::uint64_t remaining() const noexcept {
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - started_).count();
        const auto used = elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0;
        return used < duration_ ? duration_ - used : 0;
    }
};
}
void TunnelRelease::operator()(wgc_tunnel* value) const noexcept {
    if (value) { (void)wgc_cancel(value); (void)wgc_close(value); wgc_release(value); }
}
void StreamRelease::operator()(wgc_stream* value) const noexcept {
    if (value) { (void)wgc_stream_cancel(value); wgc_stream_release(value); }
}
void DatagramRelease::operator()(wgc_datagram* value) const noexcept {
    if (value) { (void)wgc_udp_cancel(value); wgc_udp_release(value); }
}
wgc_error Network::start(const wgc_config& config) noexcept {
    if (tunnel_) return WGC_BUSY;
    wgc_tunnel* value = nullptr;
    const auto result = wgc_open(&config, &value);
    tunnel_.reset(value);
    return result;
}
wgc_error Network::stop() noexcept {
    if (!tunnel_) return WGC_OK;
    (void)wgc_cancel(tunnel_.get());
    const auto result = wgc_close(tunnel_.get());
    tunnel_.reset();
    return result;
}
wgc_error Network::connect(std::string_view name, std::uint32_t family,
                           std::uint16_t port, std::uint64_t timeout_ns, Stream& out) noexcept {
    out.reset();
    if (!tunnel_) return WGC_CLOSED;
    wgc_stream* value = nullptr;
    const auto result = wgc_dial_hostname(tunnel_.get(), name.data(), name.size(), family, port, timeout_ns, &value);
    out.reset(value);
    return result;
}
wgc_error Network::request(std::string_view name, std::uint32_t family, std::uint16_t port,
                           std::span<const std::uint8_t> request,
                           std::span<std::uint8_t> response, std::uint64_t timeout_ns) noexcept {
    if (request.empty() || response.size() != request.size()) return WGC_INVALID;
    Budget budget(timeout_ns);
    Stream stream;
    auto result = connect(name, family, port, budget.remaining(), stream);
    if (result != WGC_OK) return result;
    std::size_t sent = 0;
    while (sent < request.size()) {
        std::size_t count = 0;
        result = wgc_write(stream.get(), request.data() + sent, request.size() - sent, &count, budget.remaining());
        if (result != WGC_OK) return result;
        if (!count || count > request.size() - sent) return WGC_INTERNAL;
        sent += count;
    }
    result = wgc_shutdown_write(stream.get(), budget.remaining());
    if (result != WGC_OK) return result;
    std::size_t received = 0;
    while (received < response.size()) {
        std::size_t count = 0;
        result = wgc_read(stream.get(), response.data() + received, response.size() - received, &count, budget.remaining());
        if (result != WGC_OK) return result;
        if (!count || count > response.size() - received) return WGC_INTERNAL;
        received += count;
    }
    return WGC_OK;
}
wgc_error Network::message(const wgc_endpoint& destination, std::span<const std::uint8_t> request,
                           std::span<std::uint8_t> response, std::size_t& received,
                           std::uint64_t timeout_ns) noexcept {
    received = 0;
    if (!tunnel_) return WGC_CLOSED;
    Budget budget(timeout_ns);
    wgc_datagram* value = nullptr;
    auto result = wgc_udp_open(tunnel_.get(), &destination, &value);
    Datagram flow(value);
    if (result != WGC_OK) return result;
    result = wgc_udp_send(flow.get(), request.data(), request.size(), budget.remaining());
    if (result != WGC_OK) return result;
    wgc_endpoint source{};
    return wgc_udp_recv(flow.get(), response.data(), response.size(), &received, &source, budget.remaining());
}
} // namespace portable_client
