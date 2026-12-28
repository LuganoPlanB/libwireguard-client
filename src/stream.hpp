// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_STREAM_HPP
#define WGC_STREAM_HPP
#include "internal/config.hpp"
#include <memory>
#include <atomic>
#include <span>

namespace wgc {
class PacketPolicy;
inline constexpr std::size_t stream_limit = 32;
inline constexpr std::size_t stream_receive_capacity = 16384;
inline constexpr std::size_t stream_write_capacity = 4096;
struct StreamStats {
    bool retired{};
    bool close_requested{}, close_complete{}, eof{};
    std::size_t receive_queued{}, write_queued{}, receive_peak{}, write_peak{};
    std::uint64_t received{}, consumed{}, accepted{}, submitted{}, credited{}, refused{}, write_pressure{};
    std::uint64_t closing_retained{};
};
// Borrowed caller buffers never survive these calls. PCB storage is private to
// the single owner; retained stream storage survives its parent's shutdown.
class Stream final {
public:
    struct Impl;
    explicit Stream(std::unique_ptr<Impl>) noexcept;
    ~Stream();
    [[nodiscard]] Status connected(Deadline) noexcept;
    [[nodiscard]] Status read(std::span<std::byte>, std::size_t&, Deadline) noexcept;
    [[nodiscard]] Status write(std::span<const std::byte>, std::size_t&, Deadline) noexcept;
    [[nodiscard]] Status shutdown_write(Deadline) noexcept;
    [[nodiscard]] Status cancel() noexcept;
    [[nodiscard]] StreamStats stats() const noexcept;
private:
    friend class Streams;
    std::unique_ptr<Impl> impl_;
};
class Streams final {
public:
    Streams() noexcept;
    ~Streams();
    [[nodiscard]] Status initialize(const ConfigView&, PacketPolicy&, void (*)(void*) noexcept, void*) noexcept;
    [[nodiscard]] Status dial(Endpoint, Deadline, std::shared_ptr<Stream>&, const std::atomic<Status>&) noexcept;
    // Actor only, including teardown. Returns the earliest pending dial expiry.
    [[nodiscard]] Deadline drive(Deadline) noexcept;
    void cancel() noexcept;
    void stop(Status) noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
#endif
