// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_CONFIG_CONTROL_H
#define WGC_TEST_CONFIG_CONTROL_H
#ifdef __cplusplus
extern "C" {
#endif
void config_observe_begin(int allocation, int exception_kind);
void config_observe_end(void);
int config_allocations(void);
int config_wipes96(void);
int config_wipes32(void);
int config_wipe_failures(void);
int config_host_attempts(void);
int config_host_control(void);
#ifdef __cplusplus
}
#endif
#endif
