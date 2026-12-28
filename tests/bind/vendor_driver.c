// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "vendor_driver.h"
#include "wireguard.h"
#include <string.h>
int driver_open(const void *ops, uint16_t port) {
    const wg_bind_ops_t *b = ops; return b->open(b->ctx, port);
}
int driver_send_batch(const void *ops, uint8_t **bytes, int *sizes, int count, const wgc_bind_endpoint *peer) {
    const wg_bind_ops_t *b = ops;
    wg_endpoint_t ep = {0};
    uint8_t port[2] = {(uint8_t)(peer->port >> 8), (uint8_t)peer->port};
    if (peer->family == 4) {
        ep.addr.sa4.sin_family = AF_INET;
        memcpy(&ep.addr.sa4.sin_port, port, 2);
        memcpy(&ep.addr.sa4.sin_addr, peer->address, 4);
    } else if (peer->family == 6) {
        ep.addr.sa6.sin6_family = AF_INET6;
        memcpy(&ep.addr.sa6.sin6_port, port, 2);
        memcpy(&ep.addr.sa6.sin6_addr, peer->address, 16);
    } else ep.addr.sa.sa_family = 0;
    return b->send(b->ctx, bytes, sizes, count, &ep);
}
int driver_send(const void *ops, uint8_t *bytes, int size, const wgc_bind_endpoint *peer) {
    return driver_send_batch(ops, &bytes, &size, 1, peer);
}
int driver_receive(const void *ops, uint8_t *bytes, int *size, wgc_bind_endpoint *source) {
    const wg_bind_ops_t *b = ops;
    wg_endpoint_t ep;
    memset(&ep, 0xa5, sizeof(ep));
    const int result = b->recv(b->ctx, &bytes, size, 1, &ep);
    if (result != 1) return result;
    wg_endpoint_t expected = {0};
    memset(source, 0, sizeof(*source));
    const uint8_t *port;
    if (ep.addr.sa.sa_family == AF_INET) {
        source->family = 4;
        memcpy(source->address, &ep.addr.sa4.sin_addr, 4);
        port = (const uint8_t *)&ep.addr.sa4.sin_port;
        expected.addr.sa4 = ep.addr.sa4;
    } else {
        source->family = 6;
        memcpy(source->address, &ep.addr.sa6.sin6_addr, 16);
        port = (const uint8_t *)&ep.addr.sa6.sin6_port;
        expected.addr.sa6 = ep.addr.sa6;
    }
    source->port = (uint16_t)(((uint16_t)port[0] << 8) | port[1]);
    return memcmp(&ep, &expected, sizeof(ep)) == 0 ? 1 : -2;
}
void driver_cancel(const void *ops) { const wg_bind_ops_t *b = ops; b->cancel(b->ctx); }
void driver_close(const void *ops) { const wg_bind_ops_t *b = ops; b->close(b->ctx); }
int driver_controls(const void *ops) {
    const wg_bind_ops_t *b = ops;
    wg_bind_gso_stats_t stats;
    memset(&stats, 0xa5, sizeof(stats)); b->get_gso_stats(b->ctx, &stats);
    const wg_bind_gso_stats_t zero = {0};
    return b->batch_size(b->ctx) == 1 && b->set_mark(b->ctx, 0) == 0 &&
        b->set_mark(b->ctx, 1) < 0 && memcmp(&stats, &zero, sizeof(stats)) == 0;
}
