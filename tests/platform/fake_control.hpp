// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_FAKE_CONTROL_HPP
#define WGC_TEST_FAKE_CONTROL_HPP
#include "internal/runtime.hpp"
#include <vector>

// Test-only controls, never included from src/ or an installed header.
namespace wgc::test {
struct SentDatagram { Endpoint peer; std::vector<std::byte> bytes; };
void reset(); // requires all owners destroyed and no waiters
void advance_to(std::uint64_t nanoseconds);
void set_wall_time(platform::WallTime);
void fail_after(int successful_resource_steps); // -1 disables injection
void inject(platform::Udp& socket, Endpoint source, std::span<const std::byte> datagram);
[[nodiscard]] std::vector<SentDatagram> sent();
[[nodiscard]] bool await_waiters(std::size_t count); // real bounded harness wait
[[nodiscard]] std::size_t waiters();
[[nodiscard]] std::size_t resources();
} // namespace wgc::test
#endif
