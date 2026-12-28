// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PRIVATE_LWIP_ARCH_CC_H
#define WGC_PRIVATE_LWIP_ARCH_CC_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sodium.h>
/* Upstream sodium's default sysrandom implementation supplies OS entropy. */
#define LWIP_RAND() ((uint32_t) randombytes_random())
#define LWIP_PLATFORM_DIAG(x) do { printf x; } while (0)
#define LWIP_PLATFORM_ASSERT(x) do { fprintf(stderr, "%s\n", (x)); abort(); } while (0)
#endif
