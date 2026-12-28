// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "bind_bridge.h"
#include "wireguard.h"
#include <stdlib.h>
#include <string.h>

typedef struct {
    wg_bind_ops_t ops; /* first, so the opaque table also owns this allocation */
    wgc_bind_callbacks callbacks;
    void *context;
} bridge;

static int open_bind(void *ctx, uint16_t port) {
    bridge *b = ctx;
    return b->callbacks.open(b->context, port);
}
static void close_bind(void *ctx) {
    bridge *b = ctx;
    b->callbacks.close(b->context);
}
static uint16_t read_port(const void *field) {
    const uint8_t *bytes = field;
    return (uint16_t)(((uint16_t)bytes[0] << 8) | bytes[1]);
}
static void write_port(void *field, uint16_t value) {
    uint8_t *bytes = field;
    bytes[0] = (uint8_t)(value >> 8); bytes[1] = (uint8_t)value;
}
static int send_bind(void *ctx, uint8_t **bufs, int *sizes, int count, const wg_endpoint_t *ep) {
    bridge *b = ctx;
    wgc_bind_endpoint peer = {0};
    if (!ep) return -1;
    /* Only translate vendor representation; no system call or resolver here. */
    if (ep->addr.sa.sa_family == AF_INET) {
        peer.family = 4;
        peer.port = read_port(&ep->addr.sa4.sin_port);
        memcpy(peer.address, &ep->addr.sa4.sin_addr, 4);
    } else if (ep->addr.sa.sa_family == AF_INET6) {
        if (ep->addr.sa6.sin6_scope_id != 0) return -1;
        peer.family = 6;
        peer.port = read_port(&ep->addr.sa6.sin6_port);
        memcpy(peer.address, &ep->addr.sa6.sin6_addr, 16);
    } else return -1;
    return b->callbacks.send(b->context, bufs, sizes, count, &peer);
}
static int receive_bind(void *ctx, uint8_t **bufs, int *sizes, int count, wg_endpoint_t *eps) {
    bridge *b = ctx;
    wgc_bind_endpoint peer = {0};
    if (!eps) return -1;
    const int result = b->callbacks.receive(b->context, bufs, sizes, count, &peer);
    if (result != 1) return result;
    memset(&eps[0], 0, sizeof(eps[0]));
    if (peer.family == 4) {
        eps[0].addr.sa4.sin_family = AF_INET;
        write_port(&eps[0].addr.sa4.sin_port, peer.port);
        memcpy(&eps[0].addr.sa4.sin_addr, peer.address, 4);
    } else if (peer.family == 6) {
        eps[0].addr.sa6.sin6_family = AF_INET6;
        write_port(&eps[0].addr.sa6.sin6_port, peer.port);
        memcpy(&eps[0].addr.sa6.sin6_addr, peer.address, 16);
    } else return -1;
    return result;
}
static int set_mark(void *ctx, uint32_t mark) { (void)ctx; return mark == 0 ? 0 : -1; }
static int batch_size(void *ctx) { (void)ctx; return 1; }
static void stats(void *ctx, wg_bind_gso_stats_t *out) {
    (void)ctx; if (out) memset(out, 0, sizeof(*out));
}
static void cancel_bind(void *ctx) {
    bridge *b = ctx;
    b->callbacks.cancel(b->context);
}
void *wgc_bind_bridge_create(void *ctx, const wgc_bind_callbacks *callbacks) {
    if (!ctx || !callbacks) return NULL;
    bridge *b = calloc(1, sizeof(*b));
    if (!b) return NULL;
    b->callbacks = *callbacks; b->context = ctx;
    b->ops = (wg_bind_ops_t){.open = open_bind, .close = close_bind,
        .send = send_bind, .recv = receive_bind, .set_mark = set_mark,
        .batch_size = batch_size, .get_gso_stats = stats, .cancel = cancel_bind, .ctx = b};
    return &b->ops;
}
void wgc_bind_bridge_destroy(void *ops) { free(ops); }
