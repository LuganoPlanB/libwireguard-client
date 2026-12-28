// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "probe_bridge.h"
#include <stdio.h>
#include <string.h>
struct state { int tun_cancel, tun_close, bind_cancel, bind_close; };
static int read_packet(void *ctx, uint8_t **bufs, int *sizes, int count, int offset)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)offset; return -1; }
static int recv_packet(void *ctx) { (void)ctx; return -1; }
static void tun_cancel(void *ctx) { ++((struct state *)ctx)->tun_cancel; }
static void tun_close(void *ctx) { ++((struct state *)ctx)->tun_close; }
static void bind_cancel(void *ctx) { ++((struct state *)ctx)->bind_cancel; }
static void bind_close(void *ctx) { ++((struct state *)ctx)->bind_close; }
int main(void)
{
    struct state state = {0};
    const struct probe_callbacks callbacks = {
        read_packet, tun_cancel, tun_close, recv_packet, bind_cancel, bind_close, &state
    };
    struct probe_device *device = NULL;
    if (strcmp(probe_sodium_version(), "1.0.23") != 0) return 1;
    if (probe_device_new(&device, &callbacks) != 0) return 2;
    probe_device_close(device);
    if (state.tun_cancel < 1 || state.bind_cancel < 1 || state.tun_close != 1 || state.bind_close != 1)
        return 3;
    puts("C17 device create/close, C callback table and locked sodium passed");
    return 0;
}
