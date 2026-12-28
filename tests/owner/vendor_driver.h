// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_OWNER_VENDOR_DRIVER_H
#define WGC_OWNER_VENDOR_DRIVER_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
int owner_tun_read(const void *, uint8_t *, int capacity, int offset);
int owner_tun_write(const void *, uint8_t *, int size, int offset);
int owner_tun_batch(const void *, uint8_t **, const int *, int count, int offset);
void owner_tun_cancel(const void *);
void owner_tun_close(const void *);
int owner_tun_metadata(const void *, int mtu);
#ifdef __cplusplus
}
#endif
#endif
