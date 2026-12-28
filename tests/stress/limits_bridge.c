// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "limits_bridge.h"
#include "vendor_prefix.h"
#include "workers/wg_workers.h"
#include "device/wg_pools.h"
#include "lwip/opt.h"
#include <stdlib.h>

static size_t allocated, freed;
static void* allocate(void* context) { (void)context; void* p = malloc(1); if (p) ++allocated; return p; }
static void release(void* object, void* context) { (void)context; ++freed; free(object); }
int wgc_test_resources(struct wgc_test_resource_sizes* out) {
    if (!out || WG_POOL_MAX_ELEMENTS == 0 || WG_POOL_MAX_ELEMENTS > 1024) return 1;
    *out = (struct wgc_test_resource_sizes){sizeof(wg_outbound_elem_t), sizeof(wg_inbound_elem_t), sizeof(wg_handshake_elem_t),
        WG_POOL_MAX_ELEMENTS, WG_QUEUE_HANDSHAKE_SIZE, MEMP_NUM_TCP_PCB, MEMP_NUM_UDP_PCB, MEMP_NUM_TCP_SEG, MEM_SIZE};
    wg_wait_pool_t pool;
    if (wg_wait_pool_init(&pool, WG_POOL_MAX_ELEMENTS, allocate, release, NULL, NULL) != WG_OK) return 2;
    void* held[WG_POOL_MAX_ELEMENTS];
    size_t count = 0;
    for (; count < WG_POOL_MAX_ELEMENTS; ++count) {
        held[count] = wg_wait_pool_try_get(&pool);
        if (!held[count]) break;
    }
    int failed = count != WG_POOL_MAX_ELEMENTS;
    void* excess = wg_wait_pool_try_get(&pool);
    if (excess || allocated != WG_POOL_MAX_ELEMENTS) failed = 1;
    if (excess) wg_wait_pool_put(&pool, excess);
    for (size_t i = 0; i < count; ++i) wg_wait_pool_put(&pool, held[i]);
    void* reused = wg_wait_pool_try_get(&pool);
    if (!reused || allocated != WG_POOL_MAX_ELEMENTS) failed = 1;
    if (reused) wg_wait_pool_put(&pool, reused);
    wg_wait_pool_destroy(&pool);
    return failed || allocated != freed;
}
