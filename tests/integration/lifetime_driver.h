// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_LIFETIME_DRIVER_H
#define WGC_TEST_LIFETIME_DRIVER_H
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
size_t lifetime_peer_size(void);
size_t lifetime_device_size(void);
size_t lifetime_queue_size(void);
const void *lifetime_proxy_tun(const void *);
int lifetime_seed_pcbs(void);
unsigned lifetime_pcb_count(void);
void lifetime_after_tun_read(void);
void lifetime_before_tun_read(void);
#ifdef __cplusplus
}
#endif
#endif
