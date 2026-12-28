// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_POLICY_ENGINE_BRIDGE_H
#define WGC_TEST_POLICY_ENGINE_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct policy_engine_address { uint8_t bytes[16]; uint8_t family; } policy_engine_address;
typedef struct policy_engine_prefix { policy_engine_address network; uint8_t length; } policy_engine_prefix;
int policy_engine_compare(const policy_engine_prefix *, size_t,
                          const policy_engine_address *, size_t, uint8_t *);
#ifdef __cplusplus
}
#endif
#endif
