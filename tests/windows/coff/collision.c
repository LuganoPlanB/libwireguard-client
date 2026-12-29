// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
/* Deliberately incompatible application definitions. The SDK's internal
 * references must never bind to these names, in either archive order. */
int wg_init(void) { return 73; }
int sodium_init(void) { return 91; }
static int lwip_calls;
void lwip_init(void) { ++lwip_calls; }
uint32_t sys_now(void) { return UINT32_C(0x13572468); }
int probe_collision(void)
{
    /* Volatile indirection retains the raw definitions even with /O2 /OPT:REF. */
    int (*volatile engine)(void) = wg_init;
    int (*volatile sodium)(void) = sodium_init;
    void (*volatile stack)(void) = lwip_init;
    uint32_t (*volatile clock)(void) = sys_now;
    int before = lwip_calls;
    stack();
    return engine() != 73 || sodium() != 91 || clock() != UINT32_C(0x13572468) || lwip_calls != before + 1;
}
