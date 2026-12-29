// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Test-only translation unit. Keep the production bridge source and SDK object
// unchanged; this executable alone substitutes its allocation boundary.
#include <wireguard.h>
#include <stddef.h>
void* contract_calloc(size_t, size_t);
int contract_engine_fault(int);
#if defined(WGC_CONTRACT_TEARDOWN)
const void* contract_teardown_tun(const void*);
#endif
static wg_error_t contract_device_new(wg_device_t**, const wg_tun_ops_t*, const wg_bind_ops_t*, const wg_logger_t*);
static wg_error_t contract_device_key(wg_device_t*, const wg_key_t*);
static wg_error_t contract_device_up(wg_device_t*);
#define calloc contract_calloc
#define wg_device_new contract_device_new
#define wg_device_set_private_key contract_device_key
#define wg_device_up contract_device_up
#include "../../../src/engine_bridge.c"
#undef calloc
#undef wg_device_new
#undef wg_device_set_private_key
#undef wg_device_up
static wg_error_t contract_device_new(wg_device_t** out, const wg_tun_ops_t* tun, const wg_bind_ops_t* bind, const wg_logger_t* logger) {
#if defined(WGC_CONTRACT_TEARDOWN)
    tun = contract_teardown_tun(tun);
#endif
    return contract_engine_fault(1) ? WG_ERR_NO_MEMORY : wg_device_new(out, tun, bind, logger);
}
static wg_error_t contract_device_key(wg_device_t* device, const wg_key_t* key) {
    return contract_engine_fault(2) ? WG_ERR_NO_MEMORY : wg_device_set_private_key(device, key);
}
static wg_error_t contract_device_up(wg_device_t* device) {
    const wg_error_t result = wg_device_up(device);
    return result == WG_OK && contract_engine_fault(3) ? WG_ERR_NO_MEMORY : result;
}
