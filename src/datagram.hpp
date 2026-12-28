// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_DATAGRAM_HPP
#define WGC_DATAGRAM_HPP
#include "internal/config.hpp"
#include <atomic>
#include <memory>
#include <span>

namespace wgc {
class PacketPolicy;
inline constexpr std::size_t datagram_limit = 32;
inline constexpr std::size_t datagram_queue_limit = 8;
inline constexpr std::size_t datagram_payload_capacity = 1392;
inline constexpr std::size_t datagram_total_message_limit = 128;
inline constexpr std::size_t datagram_total_byte_limit = 32768;
struct DatagramStats {
    bool retired{};
    std::uint16_t local_port{};
    std::uint64_t received{}, consumed{}, dropped{}, stale_callbacks{}, accepted{}, submitted{}, send_pressure{}, stack_pressure{};
    std::uint64_t receive_messages{}, receive_bytes{}, receive_peak{}, write_messages{}, write_bytes{}, write_peak{};
};
struct DatagramQueueStats {
    std::uint64_t receive_messages{}, receive_bytes{}, receive_peak_messages{}, receive_peak_bytes{};
    std::uint64_t write_messages{}, write_bytes{}, write_peak_messages{}, write_peak_bytes{}, dropped{}, send_pressure{};
};
[[nodiscard]] constexpr std::size_t datagram_payload_limit(AddressFamily family, std::size_t mtu) noexcept {
    const std::size_t headers = family == AddressFamily::ipv4 ? 28 : 48;
    return mtu >= headers ? mtu - headers : 0;
}
// Message storage survives parent shutdown. All PCB access stays on owner.
class Datagram final {
public:
    struct Impl;
    explicit Datagram(std::unique_ptr<Impl>) noexcept;
    ~Datagram();
    [[nodiscard]] Status opened() noexcept;
    [[nodiscard]] Status opened(Deadline) noexcept;
    [[nodiscard]] Status send(std::span<const std::byte>, Deadline) noexcept;
    [[nodiscard]] Status receive(std::span<std::byte>, std::size_t&, Endpoint&, Deadline) noexcept;
    [[nodiscard]] Status cancel() noexcept;
    // Private resolver owns the only caller and pins the parent call through
    // cleanup. Do not wait behind owner initialization after its deadline.
    void abandon() noexcept;
    [[nodiscard]] DatagramStats stats() const noexcept;
private:
    friend class Datagrams;
    std::unique_ptr<Impl> impl_;
};
class Datagrams final {
public:
    Datagrams() noexcept;
    ~Datagrams();
    [[nodiscard]] Status initialize(const ConfigView&, PacketPolicy&, void (*)(void*) noexcept, void*) noexcept;
    [[nodiscard]] Status open(Endpoint, std::shared_ptr<Datagram>&, const std::atomic<Status>&,
                              bool wait_for_slot = true) noexcept;
    [[nodiscard]] Deadline drive(Deadline) noexcept;
    void cancel() noexcept;
    void stop(Status) noexcept;
    [[nodiscard]] DatagramQueueStats stats() const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
#endif
