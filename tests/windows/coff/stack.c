// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <sodium.h>
#include <lwip/init.h>
#include <lwip/pbuf.h>
#include <lwip/timeouts.h>
#include <string.h>
static int fired;
static void timer(void *context) { ++*(int *)context; }
int probe_layout(void);
int probe_stack(void)
{
    if (probe_layout() != 0 || sodium_init() < 0) return 1;
    lwip_init();
    const unsigned char expected[] = {1, 2, 3, 4};
    unsigned char actual[sizeof expected] = {0};
    struct pbuf *packet = pbuf_alloc(PBUF_RAW, (u16_t)sizeof expected, PBUF_RAM);
    if (!packet) return 2;
    int failed = pbuf_take(packet, expected, (u16_t)sizeof expected) != ERR_OK ||
        pbuf_copy_partial(packet, actual, (u16_t)sizeof actual, 0) != sizeof actual ||
        memcmp(expected, actual, sizeof expected) != 0;
    if (pbuf_free(packet) != 1 || failed) return 3;
    fired = 0;
    sys_timeout(0, timer, &fired);
    sys_check_timeouts();
    return fired != 1 ? 4 : 0;
}
