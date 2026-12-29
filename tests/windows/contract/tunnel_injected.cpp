// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated orchestration consumer. Empty adapters observe the same private
// method boundaries used by the portable ELF wrappers; the C API and native
// engine/runtime code remain real. No adapter enters the production archive.
#include "internal/tunnel.hpp"
#include "internal/engine.hpp"
#include "internal/runtime.hpp"
#include "config.hpp"
#include "dns.hpp"
#include "datagram.hpp"
#include <atomic>
#include <limits>
#include <new>
#include <utility>
extern "C" wgc::Status contract_teardown_start(wgc::Owner*, const wgc::ConfigView&, wgc::OwnerCallbacks) noexcept;
extern "C" bool contract_teardown_ready(const wgc::Owner*) noexcept;
extern "C" wgc::Status contract_teardown_submit(wgc::Engine*, wgc::Packet) noexcept;
extern "C" wgc::Status contract_teardown_status(const wgc::Engine*) noexcept;
extern "C" wgc::Status contract_teardown_stop(wgc::Engine*) noexcept;
extern "C" void contract_teardown_event(wgc::platform::Event*) noexcept;
extern "C" wgc::Status contract_teardown_wait(wgc::platform::Event*, wgc::Deadline, const wgc::platform::Cancellation&) noexcept;
extern "C" wgc::Status contract_teardown_signal(wgc::platform::Event*) noexcept;
extern "C" wgc::Status contract_teardown_clock(const wgc::platform::Clock*, wgc::Deadline&) noexcept;
namespace wgc {
class ContractOwner : public Owner {
public:
    Status start(const ConfigView& config, OwnerCallbacks hooks) noexcept { return contract_teardown_start(this, config, hooks); }
    bool ready() const noexcept { return contract_teardown_ready(this); }
};
class ContractEngine : public Engine {
public:
    Status submit(Packet packet) noexcept { return contract_teardown_submit(this, std::move(packet)); }
    Status status() const noexcept { return contract_teardown_status(this); }
    Status stop() noexcept { return contract_teardown_stop(this); }
};
namespace platform {
class ContractEvent : public Event {
public:
    Status initialize() noexcept { contract_teardown_event(this); return Event::initialize(); }
    Status wait(Deadline deadline, const Cancellation& cancel) noexcept { return contract_teardown_wait(this, deadline, cancel); }
    Status signal() noexcept { return contract_teardown_signal(this); }
};
class ContractClock : public Clock {
public:
    Status now(Deadline& value) const noexcept { return contract_teardown_clock(this, value); }
};
}
}
#define Owner ContractOwner
#define Engine ContractEngine
#define Event ContractEvent
#define Clock ContractClock
#include "../../../src/tunnel.cpp"
