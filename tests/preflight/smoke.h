// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PREFLIGHT_SMOKE_H
#define WGC_PREFLIGHT_SMOKE_H

#ifdef __cplusplus
extern "C" {
#endif

/* Test-only ABI: zero means sodium, a worker, and loopback UDP all worked. */
int wgc_preflight_smoke(void);

#ifdef __cplusplus
}
#endif
#endif
