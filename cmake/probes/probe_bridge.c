// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "probe_bridge.h"
#include <wireguard.h>
#include <sodium.h>
#include <stdlib.h>

struct probe_device {
    wg_device_t *engine;
    struct probe_callbacks callbacks;
};
static int mtu(void *ctx) { (void)ctx; return 1420; }
static const char *name(void *ctx) { (void)ctx; return "memory-probe"; }
static int batch(void *ctx) { (void)ctx; return 1; }
static int write_packet(void *ctx, uint8_t **bufs, const int *sizes, int count, int offset)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)offset; return -1; }
static int open_bind(void *ctx, uint16_t port) { (void)ctx; (void)port; return 0; }
static int send_packet(void *ctx, uint8_t **bufs, int *sizes, int count, const wg_endpoint_t *ep)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)ep; return -1; }
static int recv_packet(void *ctx, uint8_t **bufs, int *sizes, int count, wg_endpoint_t *eps)
{
    struct probe_device *p = ctx;
    (void)bufs; (void)sizes; (void)count; (void)eps;
    return p->callbacks.bind_recv(p->callbacks.ctx);
}
static void cancel_bind(void *ctx)
{ struct probe_device *p = ctx; p->callbacks.bind_cancel(p->callbacks.ctx); }
static void close_bind(void *ctx)
{ struct probe_device *p = ctx; p->callbacks.bind_close(p->callbacks.ctx); }

int probe_device_new(struct probe_device **out, const struct probe_callbacks *callbacks)
{
    *out = NULL;
    if (wg_init() != WG_OK) return -1;
    struct probe_device *p = calloc(1, sizeof(*p));
    if (!p) return -1;
    p->callbacks = *callbacks;
    wg_tun_ops_t tun = {
        .read = callbacks->tun_read, .write = write_packet, .mtu = mtu,
        .name = name, .batch_size = batch, .close = callbacks->tun_close,
        .cancel = callbacks->tun_cancel, .ctx = callbacks->ctx
    };
    wg_bind_ops_t bind = {
        .open = open_bind, .close = close_bind, .send = send_packet,
        .recv = recv_packet, .batch_size = batch, .cancel = cancel_bind, .ctx = p
    };
    int status = (int)wg_device_new(&p->engine, &tun, &bind, NULL);
    if (status != WG_OK) { free(p); return status; }
    *out = p;
    return 0;
}
int probe_device_up(struct probe_device *device) { return (int)wg_device_up(device->engine); }
void probe_device_close(struct probe_device *device)
{
    if (!device) return;
    wg_device_close(device->engine);
    free(device);
    wg_cleanup();
}
const char *probe_sodium_version(void) { return sodium_version_string(); }
