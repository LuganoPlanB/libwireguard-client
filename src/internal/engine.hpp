// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_ENGINE_HPP
#define WGC_INTERNAL_ENGINE_HPP
#include "config.hpp"
#include "packet.hpp"
#include <memory>

namespace wgc {
struct EngineCallbacks {
    // Address-stable memory TUN table owned by Owner, alive through stop.
    const void* packet_ops{};
    // Actor-only bounded TUN queue admission after the tunnel gate.
    Status (*transmit)(void* context, Packet packet) noexcept{};
    void* context{};
};
struct EngineStats { std::uint64_t transmitted{}, received{}; bool authenticated{}; };
class Engine {
public:
    Engine() noexcept;
    ~Engine(); // control thread only; calls stop before releasing adapter state
    Engine(Engine&&) noexcept;
    Engine& operator=(Engine&&) noexcept;
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    // Control thread; preopens immutable-peer transport before engine up.
    // Copies config and callbacks; failure leaves a stopped, reusable object.
    [[nodiscard]] Status start(const ConfigView&, EngineCallbacks) noexcept;
    // Single stack-owner thread through tunnel's transmit gate only; transfers
    // bytes to bounded engine queue. No submit may overlap start or stop.
    [[nodiscard]] Status submit(Packet packet) noexcept;
    [[nodiscard]] Status status() const noexcept;
    [[nodiscard]] Status stats(EngineStats&) const noexcept;
    // Wake adapters without freeing their state. Control serializes with stop.
    void cancel() noexcept;
    // Control thread only, never from callbacks. Tunnel first closes transmit
    // admission and waits for in-flight submit calls; late owner callbacks are
    // rejected at that gate without entering Engine. Then wake, join, close.
    // Returns only after no callback can run; idempotent on a stopped object.
    [[nodiscard]] Status stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace wgc
#endif
