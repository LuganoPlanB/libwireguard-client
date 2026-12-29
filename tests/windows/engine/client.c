// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include "probe_bridge.h"
#include <stdio.h>
#include <string.h>

struct channel { HANDLE entered, cancelled; volatile LONG active, cancels, closes, failed; };
struct state { struct channel tun, bind; };
static int wait_cancel(struct channel *channel)
{
    InterlockedIncrement(&channel->active);
    if (!SetEvent(channel->entered) || WaitForSingleObject(channel->cancelled, 5000) != WAIT_OBJECT_0)
        InterlockedExchange(&channel->failed, 1);
    InterlockedDecrement(&channel->active);
    return -1;
}
static void cancel(struct channel *channel)
{
    InterlockedIncrement(&channel->cancels);
    if (!SetEvent(channel->cancelled)) InterlockedExchange(&channel->failed, 1);
}
static void close_channel(struct channel *channel)
{
    if (channel->active || channel->cancels == 0) InterlockedExchange(&channel->failed, 1);
    InterlockedIncrement(&channel->closes);
}
static int tun_read(void *ctx, uint8_t **bufs, int *sizes, int count, int offset)
{
    struct state *state = ctx;
    if (!bufs || !sizes || count != 1 || offset < 0) InterlockedExchange(&state->tun.failed, 1);
    return wait_cancel(&state->tun);
}
static int bind_recv(void *ctx) { return wait_cancel(&((struct state *)ctx)->bind); }
static void tun_cancel(void *ctx) { cancel(&((struct state *)ctx)->tun); }
static void bind_cancel(void *ctx) { cancel(&((struct state *)ctx)->bind); }
static void tun_close(void *ctx) { close_channel(&((struct state *)ctx)->tun); }
static void bind_close(void *ctx) { close_channel(&((struct state *)ctx)->bind); }
static int run_cycle(void)
{
    struct state state = {0};
    struct probe_device *device = NULL;
    int result = 1;
    struct channel *channels[] = {&state.tun, &state.bind};
    for (int i = 0; i < 2; ++i) {
        channels[i]->entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        channels[i]->cancelled = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!channels[i]->entered || !channels[i]->cancelled) goto cleanup;
    }
    struct probe_callbacks callbacks = {tun_read, tun_cancel, tun_close, bind_recv, bind_cancel, bind_close, &state};
    if (probe_device_new(&device, &callbacks) != 0 || probe_device_up(device) != 0) goto cleanup;
    if (WaitForSingleObject(state.tun.entered, 3000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(state.bind.entered, 3000) != WAIT_OBJECT_0) goto cleanup;
    probe_device_close(device);
    device = NULL;
    result = state.tun.failed || state.bind.failed || state.tun.active || state.bind.active ||
        state.tun.closes != 1 || state.bind.closes != 1 || state.tun.cancels < 1 || state.bind.cancels < 1;
cleanup:
    if (device) probe_device_close(device);
    for (int i = 0; i < 2; ++i) {
        if (channels[i]->entered) CloseHandle(channels[i]->entered);
        if (channels[i]->cancelled) CloseHandle(channels[i]->cancelled);
    }
    return result;
}
int main(void)
{
    if (strcmp(probe_sodium_version(), "1.0.23") != 0) return 2;
    for (int cycle = 0; cycle != 3; ++cycle) if (run_cycle() != 0) return 3;
    puts("C17: requested native workers started; memory callbacks entered, cancelled and joined; 3 cycles passed");
    return 0;
}
