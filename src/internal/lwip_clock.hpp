// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_LWIP_CLOCK_HPP
#define WGC_INTERNAL_LWIP_CLOCK_HPP
#include "types.hpp"
namespace wgc {
// Single stack owner only; initialize before lwIP, stop after all timer work.
[[nodiscard]] Status lwip_clock_initialize() noexcept;
void lwip_clock_stop() noexcept;
// Sticky error: owner must stop stack processing on failure. sys_now's C ABI
// has no error channel; on failure it freezes the last value, never wall time.
[[nodiscard]] Status lwip_clock_status() noexcept;
}
#endif
