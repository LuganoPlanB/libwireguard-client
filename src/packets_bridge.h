// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PACKETS_BRIDGE_H
#define WGC_PACKETS_BRIDGE_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct {
    int (*read)(void *, uint8_t **, int *, int, int);
    int (*write)(void *, uint8_t **, const int *, int, int);
    int (*mtu)(void *);
    void (*cancel)(void *);
} wgc_packets_callbacks;
/* Opaque wg_tun_ops_t, freed only after all users join. Buffers are borrowed. */
void *wgc_packets_bridge_create(void *, const wgc_packets_callbacks *);
void wgc_packets_bridge_destroy(void *);
#ifdef __cplusplus
}
#endif
#endif
