// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_EXAMPLE_NETWORK_HPP
#define WGC_EXAMPLE_NETWORK_HPP

#include "wireguard_client.h"
#include <cstdint>
#include <memory>
#include <span>
#include <string_view>

namespace portable_client {
struct TunnelRelease {
    void operator()(wgc_tunnel* value) const noexcept;
};
struct StreamRelease {
    void operator()(wgc_stream* value) const noexcept;
};
struct DatagramRelease {
    void operator()(wgc_datagram* value) const noexcept;
};
using Tunnel = std::unique_ptr<wgc_tunnel, TunnelRelease>;
using Stream = std::unique_ptr<wgc_stream, StreamRelease>;
using Datagram = std::unique_ptr<wgc_datagram, DatagramRelease>;

// One application network boundary. Calls are synchronous: no task outlives
// its borrowed buffers. Callers must join their own tasks before destruction.
class Network {
public:
    Network() = default;
    Network(const Network&) = delete;
    Network& operator=(const Network&) = delete;
    Network(Network&&) noexcept = default;
    Network& operator=(Network&&) noexcept = default;
    ~Network() = default;

    wgc_error start(const wgc_config& config) noexcept;
    wgc_error stop() noexcept;
    // Used again for every redirect/retry; no remembered address grants access.
    wgc_error connect(std::string_view name, std::uint32_t family,
                      std::uint16_t port, std::uint64_t timeout_ns, Stream& out) noexcept;
    // Bounded echo protocol: response has exactly request.size() bytes.
    wgc_error request(std::string_view name, std::uint32_t family, std::uint16_t port,
                      std::span<const std::uint8_t> request,
                      std::span<std::uint8_t> response, std::uint64_t timeout_ns) noexcept;
    wgc_error message(const wgc_endpoint& destination, std::span<const std::uint8_t> request,
                      std::span<std::uint8_t> response, std::size_t& received,
                      std::uint64_t timeout_ns) noexcept;
private:
    Tunnel tunnel_;
};
} // namespace portable_client
#endif
