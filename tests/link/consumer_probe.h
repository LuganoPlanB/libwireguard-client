// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_CONSUMER_PROBE_H
#define WGC_TEST_CONSUMER_PROBE_H
#include <stddef.h>
#include <string.h>
/* Checked against wg_error_t by the separate native C vendor smoke. */
typedef unsigned int wgc_probe_engine_status;
#ifdef __cplusplus
extern "C" {
#endif
/* Private ABI probes, not the future installed/public header. No vendor types. */
int wgc_private_clock_initialize(void);
int wgc_private_clock_status(void);
void wgc_private_clock_stop(void);
int wgc_private_sodium_init(void);
const char *wgc_private_sodium_version_string(void);
void wgc_private_randombytes_buf(void *, size_t);
void wgc_private_sodium_memzero(void *, size_t);
wgc_probe_engine_status wgc_private_wg_init(void);
void wgc_private_wg_cleanup(void);
void wgc_private_lwip_init(void);
#ifdef __cplusplus
}
#endif
#ifndef WGC_CONSUMER_DECLARATIONS_ONLY
static int exercise_bundle(void)
{
    if (wgc_private_clock_initialize() != 0) return 1;
    if (wgc_private_sodium_init() < 0 ||
        strcmp(wgc_private_sodium_version_string(), "1.0.23") != 0) {
        wgc_private_clock_stop(); return 2;
    }
    unsigned char entropy[32];
    wgc_private_randombytes_buf(entropy, sizeof entropy);
    wgc_private_sodium_memzero(entropy, sizeof entropy);
    wgc_private_lwip_init();
    if (wgc_private_clock_status() != 0) { wgc_private_clock_stop(); return 3; }
    if (wgc_private_wg_init() != 0) { wgc_private_clock_stop(); return 4; }
    wgc_private_wg_cleanup();
    wgc_private_clock_stop();
    return 0;
}
#endif
#endif
