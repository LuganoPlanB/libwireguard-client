// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/engine.hpp"
#include "bind.hpp"
#include "engine_bridge.h"
#include <array>
#include <algorithm>
#include <new>
#include <utility>

namespace wgc {
namespace {
Status map(int result) noexcept {
    return result == 0 ? Status::ok : result == 1 ? Status::exhausted :
        result == 2 ? Status::invalid_argument : Status::system_error;
}
}
struct Engine::Impl {
    EngineCallbacks callbacks;
    Bind bind;
    wgc_engine_device* device{};
    ~Impl() { wgc_engine_destroy(device); bind.close(); }
};
Engine::Engine() noexcept = default;
Engine::~Engine() = default;
Engine::Engine(Engine&&) noexcept = default;
Engine& Engine::operator=(Engine&&) noexcept = default;
Status Engine::start(const ConfigView& config, EngineCallbacks callbacks) noexcept {
    if (impl_ || !callbacks.packet_ops || !callbacks.transmit || !callbacks.context ||
        config.private_key.size() != 32 || config.peer_key.size() != 32 ||
        (!config.preshared_key.empty() && config.preshared_key.size() != 32) ||
        config.allowed.empty() || config.allowed.size() > 256) return Status::invalid_argument;
    try {
        auto next = std::make_unique<Impl>(); next->callbacks = callbacks;
        // Never trust wg_device_up's ignored bind-open result.
        auto status = next->bind.open(config.peer);
        if (status != Status::ok) return status;
        status = map(wgc_engine_create(&next->device, callbacks.packet_ops, next->bind.vendor_ops()));
        if (status != Status::ok) return status;
        std::array<wgc_engine_prefix, 256> prefixes{};
        for (std::size_t i = 0; i < config.allowed.size(); ++i) {
            const auto& input = config.allowed[i]; auto& output = prefixes[i];
            std::copy(input.network.octets.begin(), input.network.octets.end(), reinterpret_cast<std::byte*>(output.address));
            output.family = input.network.family == AddressFamily::ipv4 ? 4 : 6;
            output.length = input.length;
        }
        wgc_engine_config settings{};
        settings.private_key = reinterpret_cast<const std::uint8_t*>(config.private_key.data());
        settings.peer_key = reinterpret_cast<const std::uint8_t*>(config.peer_key.data());
        settings.preshared_key = config.preshared_key.empty() ? nullptr : reinterpret_cast<const std::uint8_t*>(config.preshared_key.data());
        std::copy(config.peer.address.octets.begin(), config.peer.address.octets.end(), reinterpret_cast<std::byte*>(settings.endpoint));
        settings.family = config.peer.address.family == AddressFamily::ipv4 ? 4 : 6;
        settings.port = config.peer.port; settings.keepalive = static_cast<std::uint16_t>(config.keepalive_seconds);
        settings.prefixes = prefixes.data(); settings.prefix_count = config.allowed.size();
        status = map(wgc_engine_configure(next->device, &settings));
        if (status != Status::ok) return status;
        status = map(wgc_engine_up(next->device));
        if (status != Status::ok) return status;
        status = next->bind.status();
        if (status != Status::ok) return status;
        impl_ = std::move(next); return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Status Engine::submit(Packet packet) noexcept {
    if (!impl_) return Status::closed;
    const auto current = impl_->bind.status();
    return current == Status::ok ? impl_->callbacks.transmit(impl_->callbacks.context, std::move(packet)) : current;
}
Status Engine::status() const noexcept { return impl_ ? impl_->bind.status() : Status::closed; }
Status Engine::stats(EngineStats& out) const noexcept {
    out = {};
    if (!impl_) return Status::closed;
    wgc_engine_stats value{};
    const auto result = map(wgc_engine_snapshot(impl_->device, &value));
    if (result == Status::ok) out = {value.transmitted, value.received, value.authenticated != 0};
    return result;
}
void Engine::cancel() noexcept { if (impl_) wgc_engine_cancel(impl_->device); }
Status Engine::stop() noexcept {
    if (!impl_) return Status::ok;
    wgc_engine_destroy(impl_->device);
    impl_->device = nullptr;
    // The last joined receive callback may have latched a terminal cause after
    // control's pre-stop snapshot. Observe it before destroying bind storage.
    const auto result = impl_->bind.status();
    impl_.reset(); return result;
}
}
