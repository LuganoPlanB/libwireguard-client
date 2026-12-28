// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_OWNER_HPP
#define WGC_INTERNAL_OWNER_HPP
#include "config.hpp"
#include "packet.hpp"
#include <memory>
#include <atomic>
#include <limits>
#include <span>
#include <string_view>

namespace wgc {
class Stream;
class Datagram;
struct DatagramQueueStats;
enum class FlowKind { stream, datagram };
struct OwnerCallbacks {
    // Only on stack-owner thread, including timers/queued work. Always consumes
    // packet. Tunnel's gate rejects late output with Status::closed without
    // entering Engine once shutdown begins; context lives through Owner::stop.
    Status (*transmit)(void* context, Packet packet) noexcept{};
    void* context{};
    // Private module dispatch only, never application code. Borrowed bytes live
    // only during this bounded, nonwaiting handler; context lives through stop.
    // Exceptions are contained by the worker. Errors supply an empty span.
    void (*command)(void*, std::uint64_t token, Status, std::span<const std::byte>){};
};
struct OwnerCommand {
    std::uint64_t token{};
    Deadline ready{};
    Deadline deadline{std::numeric_limits<std::uint64_t>::max()};
    Packet payload;
};
struct OwnerStats {
    std::uint64_t loops{}, timer_checks{}, waits{}, wakes{}, commands{}, expired{},
        input{}, input_drops{}, rx_contentions{}, queued{}, bytes{}, peak_queued{}, peak_bytes{};
};
// Facade for bounded commands. lwIP objects exist only in its implementation
// and are touched only by its one worker, including pbuf freeing and timers.
class Owner {
public:
    Owner() noexcept;
    ~Owner();
    Owner(Owner&&) noexcept;
    Owner& operator=(Owner&&) noexcept;
    Owner(const Owner&) = delete;
    Owner& operator=(const Owner&) = delete;
    [[nodiscard]] Status start(const ConfigView&, OwnerCallbacks) noexcept;
    [[nodiscard]] Status post(OwnerCommand command) noexcept;
    [[nodiscard]] Status status() const noexcept;
    [[nodiscard]] bool ready() const noexcept;
    [[nodiscard]] OwnerStats stats() const noexcept;
    // Actor-only primitives for internal flow modules. They return denied from
    // other threads before any policy/stack access; no public raw-IP API exists.
    [[nodiscard]] Status permit(FlowKind, Endpoint local, Endpoint remote, FlowId&) noexcept;
    [[nodiscard]] Status send_ip(Packet) noexcept;
    [[nodiscard]] Status schedule(std::uint32_t milliseconds, std::uint64_t token) noexcept;
    [[nodiscard]] Status queue_transmit(Packet) noexcept;
    [[nodiscard]] const void* packet_ops() const noexcept;
    // Control-side bounded queue snapshot; may wait for a worker's copy.
    [[nodiscard]] std::size_t packet_occupancy(bool transmit) const noexcept;
    [[nodiscard]] static bool on_stack_thread() noexcept;
    // Caller threads: copy borrowed input before returning, enqueue in order.
    // Dial and resolve apply policy before issuing any inner traffic.
    [[nodiscard]] Status dial(FlowKind, Endpoint, Deadline, FlowId& out) noexcept;
    [[nodiscard]] Status dial_stream(Endpoint, Deadline, std::shared_ptr<Stream>&, const std::atomic<Status>&) noexcept;
    void cancel_streams() noexcept;
    [[nodiscard]] Status open_datagram(Endpoint, std::shared_ptr<Datagram>&, const std::atomic<Status>&,
                                       bool wait_for_slot = true) noexcept;
    [[nodiscard]] DatagramQueueStats datagram_stats() const noexcept;
    [[nodiscard]] Status resolve(std::string_view name, AddressFamily,
                                 Deadline, FlowId& out) noexcept;
    [[nodiscard]] Status write(FlowId, std::span<const std::byte>) noexcept;
    // Copies available bytes, reports exact count; never retains output span.
    [[nodiscard]] Status read(FlowId, std::span<std::byte>, std::size_t& count) noexcept;
    [[nodiscard]] Status cancel(FlowId) noexcept;
    // Engine workers: consumes bytes into bounded ingress queue; no lwIP call.
    [[nodiscard]] Status receive(Packet packet) noexcept;
    // Control thread, after tunnel closes/drains transmit gate and engine joins.
    // Ingress/context stay alive through engine join. Drain/free on owner, join;
    // transmit attempts during cleanup still hit the closed tunnel gate.
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace wgc
#endif
