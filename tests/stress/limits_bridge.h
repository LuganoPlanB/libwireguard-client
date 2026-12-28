// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_LIMITS_BRIDGE_H
#define WGC_TEST_LIMITS_BRIDGE_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
struct wgc_test_resource_sizes {
    size_t outbound, inbound, handshake, pool_cap, handshake_slots, tcp_pcbs, udp_pcbs, tcp_segments, lwip_heap;
};
int wgc_test_resources(struct wgc_test_resource_sizes*);
#ifdef __cplusplus
}
#endif
#endif
