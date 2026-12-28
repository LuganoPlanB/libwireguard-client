// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_BOUNDARY_CONTROL_H
#define WGC_TEST_BOUNDARY_CONTROL_H
#include "wireguard_client.h"
#ifdef __cplusplus
extern "C" {
#endif
void boundary_inject(int kind, int acquisition);
int boundary_acquired(void);
int boundary_destroyed(void);
int boundary_live(void);
int boundary_lifetime_failures(void);
/* Probe flags require the intended held-work injection, both completions and
 * joins, cancellation and context destruction after the joins. */
#define BOUNDARY_PROBE_ALL 127
int boundary_probe_flags(void);
int boundary_contexts(void);
int boundary_callback_worker(int kind, int acquisition, int worker);
int boundary_network_attempts(void);
int boundary_network_control(void);
#ifdef __cplusplus
}
#endif
#endif
