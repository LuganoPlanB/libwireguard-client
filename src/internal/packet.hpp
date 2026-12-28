// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_PACKET_HPP
#define WGC_INTERNAL_PACKET_HPP
#include "types.hpp"
#include <memory>
#include <span>

namespace wgc {
// Owns bytes only, never a pbuf or vendor allocation. Copy checks the individual
// maximum before allocation; queues separately enforce packet/byte budgets.
// No queued borrowed spans. Failure clears out; copying out's own bytes is safe.
class Packet {
public:
    Packet() noexcept;
    ~Packet();
    Packet(Packet&&) noexcept;
    Packet& operator=(Packet&&) noexcept;
    Packet(const Packet&) = delete;
    Packet& operator=(const Packet&) = delete;
    [[nodiscard]] static Status copy(std::span<const std::byte>,
                                     std::size_t maximum, Packet& out) noexcept;
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept;
private:
    struct Storage;
    std::unique_ptr<Storage> storage_;
};
} // namespace wgc
#endif
