// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/tunnel.hpp"
#include "internal/engine.hpp"
#include <type_traits>

static_assert(sizeof(wgc::Address::octets) == 16);
static_assert(std::is_trivially_copyable_v<wgc::Endpoint>);
static_assert(std::is_trivially_copyable_v<wgc::Deadline>);
static_assert(std::is_trivially_copyable_v<wgc::FlowId>);
static_assert(!std::is_copy_constructible_v<wgc::Packet>);
static_assert(std::is_nothrow_move_constructible_v<wgc::Packet>);
static_assert(!std::is_copy_constructible_v<wgc::Engine>);
static_assert(std::is_nothrow_move_constructible_v<wgc::Engine>);
static_assert(!std::is_copy_constructible_v<wgc::Owner>);
static_assert(std::is_nothrow_move_constructible_v<wgc::Owner>);
static_assert(!std::is_copy_constructible_v<wgc::Tunnel>);
int main() {
    const wgc::Endpoint empty{};
    return empty.port == 0 && wgc::FlowId{}.value == 0 ? 0 : 1;
}
