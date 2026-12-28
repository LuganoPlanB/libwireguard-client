// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_POLICY_HPP
#define WGC_INTERNAL_POLICY_HPP
#include "config.hpp"
#include <span>

namespace wgc {
// Pure value checks, on any caller thread. Omitted families, empty sets and
// excluded destinations are denied; no result requests direct host access.
[[nodiscard]] bool inner_unicast(const Address&) noexcept;
[[nodiscard]] bool cidr_contains(const Prefix&, const Address&) noexcept;
[[nodiscard]] Status check_destination(const Address&, const ConfigView&) noexcept;
// Authenticated remote source: same remote-address rule as a destination.
[[nodiscard]] Status check_inner_source(const Address&, const ConfigView&) noexcept;
[[nodiscard]] Status check_local_source(const Address&, const ConfigView&) noexcept;
// Copies the exact normalized snapshot entries for the engine adapter. No
// implicit default route, widening, sorting or special-address permission.
// On failure count is zero and output is unchanged. Caller owns output storage.
[[nodiscard]] Status engine_allowed_ips(const ConfigView&, std::span<Prefix> output,
                                       std::size_t& count) noexcept;
} // namespace wgc
#endif
