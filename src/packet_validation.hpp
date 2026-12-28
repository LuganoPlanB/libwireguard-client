// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PACKET_VALIDATION_HPP
#define WGC_PACKET_VALIDATION_HPP
#include "internal/config.hpp"
#include <array>
#include <span>
#include <utility>

namespace wgc {
enum class InnerProtocol : std::uint8_t { tcp = 6, udp = 17 };
enum class PacketDirection { transmit, receive_authenticated };
enum class PacketDrop : std::size_t {
    none, malformed, too_large, address, unsupported, unsolicited, unrelated, count
};
inline constexpr std::size_t packet_flow_capacity = 256;
struct PacketCounters {
    std::array<std::uint64_t, static_cast<std::size_t>(PacketDrop::count)> transmit_drops{};
    std::array<std::uint64_t, static_cast<std::size_t>(PacketDrop::count)> receive_drops{};
    std::uint64_t transmitted{}, received{};
};

// One stack owner serializes all operations, including validation after queued
// authenticated receive. No allocation, I/O, callbacks or retained packet spans.
// The immutable validated snapshot must outlive this noncopyable admission state.
// This is permission metadata, not a TCP stack, flow handle or transport API.
class PacketPolicy final {
public:
    // Non-owning, move-only admission ticket. Preparing never changes TX
    // permission/signatures/counters; commit once only after transport admission.
    class Transmission {
    public:
        Transmission() noexcept = default;
        Transmission(Transmission&& other) noexcept { *this = std::move(other); }
        Transmission& operator=(Transmission&& other) noexcept {
            if (this != &other) {
                policy_ = std::exchange(other.policy_, nullptr);
                id_ = other.id_; transport_ = other.transport_; length_ = other.length_;
                signature_ = other.signature_;
            }
            return *this;
        }
        Transmission(const Transmission&) = delete;
        Transmission& operator=(const Transmission&) = delete;
    private:
        friend class PacketPolicy;
        PacketPolicy* policy_{};
        FlowId id_{};
        std::array<std::byte, 8> transport_{};
        std::size_t length_{};
        bool signature_{};
    };
    explicit PacketPolicy(const ConfigView&) noexcept;
    PacketPolicy(const PacketPolicy&) = delete;
    PacketPolicy& operator=(const PacketPolicy&) = delete;
    [[nodiscard]] Status permit_flow(InnerProtocol, Endpoint local, Endpoint remote, FlowId& out) noexcept;
    [[nodiscard]] Status retire_flow(FlowId) noexcept;
    // Receive must already have engine authentication and AllowedIPs checks.
    // Success supplies the associated live flow. Failure clears it and records
    // one sanitized reason; callers drop rather than retrying on the host.
    [[nodiscard]] Status validate(PacketDirection, std::span<const std::byte>, FlowId& out) noexcept;
    [[nodiscard]] Status prepare_transmit(std::span<const std::byte>, Transmission&) noexcept;
    [[nodiscard]] Status commit_transmit(Transmission&) noexcept;
    [[nodiscard]] const PacketCounters& counters() const noexcept { return counters_; }
private:
    struct Signature {
        std::array<std::byte, 8> transport{};
        std::size_t length{};
        bool valid{};
    };
    struct Flow {
        Endpoint local{}, remote{};
        InnerProtocol protocol{};
        FlowId id{};
        Signature transmitted{}, received{};
    };
    ConfigView config_;
    std::array<Flow, packet_flow_capacity> flows_{};
    std::uint64_t next_id_{1};
    PacketCounters counters_{};
    [[nodiscard]] Flow* find(InnerProtocol, const Endpoint& source, const Endpoint& destination,
                            PacketDirection) noexcept;
    [[nodiscard]] Status drop(PacketDirection, PacketDrop) noexcept;
    [[nodiscard]] Status check(PacketDirection, std::span<const std::byte>, FlowId&, Transmission*) noexcept;
};
}
#endif
