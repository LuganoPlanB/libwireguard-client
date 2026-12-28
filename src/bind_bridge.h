// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_BIND_BRIDGE_H
#define WGC_BIND_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Private C boundary. No vendor or native type reaches C++ consumers. */
enum { WGC_BIND_MAX_TX_BATCH = 128 }; /* Pinned engine's WG_RTC_SEND_BATCH. */
typedef struct {
    uint8_t address[16];
    uint16_t port;
    uint8_t family; /* 4 or 6; octets in network order, port in host order */
} wgc_bind_endpoint;
typedef struct {
    int (*open)(void *, uint16_t);
    void (*close)(void *);
    int (*send)(void *, uint8_t **, int *, int, const wgc_bind_endpoint *);
    int (*receive)(void *, uint8_t **, int *, int, wgc_bind_endpoint *);
    void (*cancel)(void *);
} wgc_bind_callbacks;
/* Result is an opaque wg_bind_ops_t pointer, owned until destroy after join. */
void *wgc_bind_bridge_create(void *, const wgc_bind_callbacks *);
void wgc_bind_bridge_destroy(void *);
#ifdef __cplusplus
}
#endif
#endif
