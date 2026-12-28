// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_TUNNEL_HPP
#define WGC_INTERNAL_TUNNEL_HPP
#include "config.hpp"
#include "owner.hpp"
#include <memory>

namespace wgc {
class ConfigSnapshot;
struct TunnelStatus {
    bool closed{}, cancelled{}, authenticated{};
    Status terminal{Status::ok};
    std::uint64_t transmitted{}, received{};
};
// Portable orchestration facade used by future C ABI entry points. No vendor
// headers, OS handles, native wait types or application transport hooks.
class Tunnel {
public:
    Tunnel() noexcept;
    ~Tunnel();
    Tunnel(const Tunnel&) = delete;
    Tunnel& operator=(const Tunnel&) = delete;
    // Serialized control thread: validate/copy; start owner with transmit gate
    // closed; Engine::start preopens transport and starts engine. Open transmit
    // gate and publish readiness only after every step succeeds.
    [[nodiscard]] Status open(std::unique_ptr<ConfigSnapshot>) noexcept;
    [[nodiscard]] Status status(TunnelStatus&) noexcept;
    [[nodiscard]] Status cancel() noexcept;
    [[nodiscard]] Status dial(FlowKind, Endpoint, Deadline, FlowId& out) noexcept;
    [[nodiscard]] Status dial_stream(Endpoint, Deadline, std::shared_ptr<Stream>&) noexcept;
    // Success admits one facade call through publication, like dial_stream.
    [[nodiscard]] Status open_datagram(Endpoint, std::shared_ptr<Datagram>&, bool wait_for_slot = true) noexcept;
    [[nodiscard]] Status datagram_stats(DatagramQueueStats&) noexcept;
    // Caller holds begin_call through result publication; snapshot is pinned.
    [[nodiscard]] Status resolve_addresses(std::string_view, AddressFamily, Deadline,
                                           std::span<Address>, std::size_t&) noexcept;
    // C facade admission. Successful dial_stream also admits one call; its
    // caller must end_call after publishing the final result/output.
    [[nodiscard]] Status begin_call() noexcept;
    void end_call() noexcept;
    [[nodiscard]] Status resolve(std::string_view, AddressFamily, Deadline, FlowId& out) noexcept;
    [[nodiscard]] Status write(FlowId, std::span<const std::byte>) noexcept;
    [[nodiscard]] Status read(FlowId, std::span<std::byte>, std::size_t& count) noexcept;
    [[nodiscard]] Status cancel(FlowId) noexcept;
    // Control thread: close caller admission/settle active facade calls, then
    // close tunnel-owned transmit gate and wait for in-flight submit calls.
    // Late owner output returns closed without entering Engine. Stop/join engine
    // with owner ingress alive, stop owner, then release gate/context/storage.
    [[nodiscard]] Status close() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace wgc
#endif
