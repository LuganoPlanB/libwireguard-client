// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PROBE_BRIDGE_H
#define WGC_PROBE_BRIDGE_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
struct probe_device;
struct probe_callbacks {
    int (*tun_read)(void *, uint8_t **, int *, int, int);
    void (*tun_cancel)(void *);
    void (*tun_close)(void *);
    int (*bind_recv)(void *);
    void (*bind_cancel)(void *);
    void (*bind_close)(void *);
    void *ctx;
};
int probe_device_new(struct probe_device **out, const struct probe_callbacks *callbacks);
int probe_device_up(struct probe_device *device);
void probe_device_close(struct probe_device *device);
const char *probe_sodium_version(void);
#ifdef __cplusplus
}
#endif
#endif
