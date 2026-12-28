// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PACKETS_HPP
#define WGC_PACKETS_HPP
#include "packet_validation.hpp"
#include "internal/packet.hpp"
#include <memory>
#include <span>

namespace wgc {
struct PacketQueueStats {
    std::size_t packets{}, bytes{}, peak_packets{}, peak_bytes{}, allocated_bytes{};
    std::uint64_t pressure{}, rejected{}, dropped{};
};
struct PacketQueueWake {
    // Internal coalescing wake only; must never wait or invoke application code.
    void (*signal)(void*) noexcept{};
    void* context{};
};
// Address-stable engine TUN adapter. Config/policy and wake context outlive it.
// Initialize before workers; destroy only after cancel and engine/owner joins.
// Only output/receive touch policy or lwIP, and only on the stack owner.
class Packets final {
public:
    Packets() noexcept;
    ~Packets();
    Packets(const Packets&) = delete;
    Packets& operator=(const Packets&) = delete;
    [[nodiscard]] Status initialize(const ConfigView&, PacketPolicy&, PacketQueueWake) noexcept;
    [[nodiscard]] const void* vendor_ops() const noexcept;
    // Borrows a complete pbuf chain; copies tot_len and never retains/references
    // or frees the pbuf. The owner retains its original release obligation.
    // One try-lock attempt; contention is counted pressure, with no policy or
    // queue change. Rejection accounting never waits for the worker queue lock.
    [[nodiscard]] Status output(const void* pbuf_chain) noexcept;
    // Engine workers transfer an owned copy; no stack/policy entry here.
    [[nodiscard]] Status ingress(Packet packet) noexcept;
    // Owner only, after policy and the tunnel gate. Copies into engine TUN TX.
    [[nodiscard]] Status transmit(Packet packet) noexcept;
    // Nonblocking owner dequeue. Policy checks authenticated ingress here.
    // Empty returns exhausted; busy returns contended (caller must retry without
    // relying on a new packet wake); closed returns closed. No span retained.
    [[nodiscard]] Status receive(std::span<std::byte>, std::size_t& count) noexcept;
    [[nodiscard]] PacketQueueStats stats(bool transmit) const noexcept;
    // First terminal runtime failure, latched for engine orchestration. Pressure
    // and policy drops are ordinary loss and leave this status OK.
    [[nodiscard]] Status status() const noexcept;
    // May race enqueue/dequeue/read; sticky, purges bytes and wakes all waits.
    // Never frees callback state. Engine close callback also uses this path.
    void cancel() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
#endif
