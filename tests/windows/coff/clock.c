// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
/* Probe only. L6 supplies the portable production clock adapter. */
uint32_t sys_now(void) { return (uint32_t)GetTickCount64(); }
/* Keep a real relocation in a CFG-instrumented data section. */
uint32_t (*coff_clock_callback)(void) = sys_now;
