// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "peer.h"
#include <sodium.h>
int contract_identity(uint8_t private_key[32], uint8_t public_key[32]) {
    if (sodium_init() < 0) return -1;
    randombytes_buf(private_key, 32);
    return crypto_scalarmult_curve25519_base(public_key, private_key);
}
void contract_wipe(void* pointer, unsigned long long size) { sodium_memzero(pointer, (size_t)size); }
