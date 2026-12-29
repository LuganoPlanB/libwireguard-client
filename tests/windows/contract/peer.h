// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_CONTRACT_PEER_H
#define WGC_CONTRACT_PEER_H
#include <stdint.h>
typedef struct contract_peer_profile {
    uint8_t private_key[32], client_public[32], psk[32];
    uint32_t use_psk, silent;
} contract_peer_profile;
typedef struct contract_peer_report {
    uint64_t echo_queued, echo_acked, rx_drops, tx_refused, alloc_failures;
    uint32_t eof_seen, send_window, unacked_bytes, unsent_bytes, retransmits;
} contract_peer_report;
#ifdef __cplusplus
extern "C" {
#endif
int contract_identity(uint8_t private_key[32], uint8_t public_key[32]);
void contract_wipe(void*, unsigned long long);
#ifdef __cplusplus
}
#endif
#endif
