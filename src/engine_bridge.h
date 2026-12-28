// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_ENGINE_BRIDGE_H
#define WGC_ENGINE_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
struct wgc_engine_device;
typedef struct wgc_engine_prefix {
    uint8_t address[16];
    uint8_t family, length;
} wgc_engine_prefix;
typedef struct wgc_engine_config {
    const uint8_t *private_key, *peer_key, *preshared_key;
    uint8_t endpoint[16];
    uint8_t family;
    uint16_t port, keepalive;
    const wgc_engine_prefix *prefixes;
    size_t prefix_count;
} wgc_engine_config;
typedef struct wgc_engine_stats {
    uint64_t transmitted, received;
    uint32_t authenticated;
} wgc_engine_stats;
/* Private stable results: 0 OK, 1 resource, 2 invalid, 3 internal. */
int wgc_engine_create(struct wgc_engine_device **, const void *tun, const void *bind);
int wgc_engine_configure(struct wgc_engine_device *, const wgc_engine_config *);
int wgc_engine_up(struct wgc_engine_device *);
int wgc_engine_snapshot(struct wgc_engine_device *, wgc_engine_stats *);
void wgc_engine_cancel(struct wgc_engine_device *);
void wgc_engine_destroy(struct wgc_engine_device *);
#ifdef __cplusplus
}
#endif
#endif
