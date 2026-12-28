// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "consumer_probe.h"
#include <stdint.h>
/* Independent application-owned symbols deliberately retain upstream names. */
static int app_calls;
int sodium_init(void) { ++app_calls; return 101; }
int wg_init(void) { ++app_calls; return 102; }
void lwip_init(void) { ++app_calls; }
uint32_t sys_now(void) { ++app_calls; return UINT32_C(0x12345678); }
void randombytes_buf(void *data, size_t count) { ++app_calls; memset(data, 0x5a, count); }
void *tcp_new(void) { ++app_calls; return &app_calls; }
int main(void)
{
    unsigned char byte = 0;
    if (sodium_init() != 101 || wg_init() != 102) return 10;
    lwip_init();
    if (sys_now() != UINT32_C(0x12345678) || tcp_new() != &app_calls) return 11;
    randombytes_buf(&byte, 1);
    if (app_calls != 6 || byte != 0x5a) return 12;
    const int result = exercise_bundle();
    return result == 0 && app_calls == 6 ? 0 : 13;
}
