// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_VENDOR_DRIVER_H
#define WGC_TEST_VENDOR_DRIVER_H
#include "bind_bridge.h"
#ifdef __cplusplus
extern "C" {
#endif
int driver_open(const void *, uint16_t);
int driver_send(const void *, uint8_t *, int, const wgc_bind_endpoint *);
int driver_send_batch(const void *, uint8_t **, int *, int, const wgc_bind_endpoint *);
int driver_receive(const void *, uint8_t *, int *, wgc_bind_endpoint *);
void driver_cancel(const void *);
void driver_close(const void *);
int driver_controls(const void *);
#ifdef __cplusplus
}
#endif
#endif
