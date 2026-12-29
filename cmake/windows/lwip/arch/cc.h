// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_WINDOWS_LWIP_ARCH_CC_H
#define WGC_WINDOWS_LWIP_ARCH_CC_H
#include "../../../ports/lwip/arch/cc.h"
#ifndef _MSC_VER
#error This lwIP packing adapter requires MSVC
#endif
/* Scope each upstream wire structure, restoring the caller's packing setting.
 * Shared diagnostics, entropy and options remain in the common lwIP port. */
#define PACK_STRUCT_BEGIN __pragma(pack(push, 1))
#define PACK_STRUCT_END __pragma(pack(pop))
#define PACK_STRUCT_STRUCT
#endif
