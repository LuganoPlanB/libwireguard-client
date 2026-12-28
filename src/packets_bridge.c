// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "packets_bridge.h"
#include "wireguard.h"
#include <stdlib.h>
typedef struct {
    wg_tun_ops_t ops;
    wgc_packets_callbacks callbacks;
    void *context;
} bridge;
static int read_packets(void *ctx, uint8_t **bufs, int *sizes, int count, int offset) {
    bridge *b = ctx;
    return b->callbacks.read(b->context, bufs, sizes, count, offset);
}
static int write_packets(void *ctx, uint8_t **bufs, const int *sizes, int count, int offset) {
    bridge *b = ctx;
    return b->callbacks.write(b->context, bufs, sizes, count, offset);
}
static int mtu(void *ctx) { bridge *b = ctx; return b->callbacks.mtu(b->context); }
static const char *name(void *ctx) { (void)ctx; return "wgc-inner"; }
static int batch(void *ctx) { (void)ctx; return 1; }
static int events(void *ctx) { (void)ctx; return 0; }
static void cancel(void *ctx) { bridge *b = ctx; b->callbacks.cancel(b->context); }
void *wgc_packets_bridge_create(void *ctx, const wgc_packets_callbacks *callbacks) {
    if (!ctx || !callbacks) return NULL;
    bridge *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->context = ctx; b->callbacks = *callbacks;
    b->ops = (wg_tun_ops_t){.read = read_packets, .write = write_packets,
        .mtu = mtu, .name = name, .batch_size = batch, .events = events,
        .close = cancel, .cancel = cancel, .ctx = b};
    return &b->ops;
}
void wgc_packets_bridge_destroy(void *ops) { free(ops); }
