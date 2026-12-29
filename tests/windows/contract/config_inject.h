// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_CONTRACT_CONFIG_INJECT_H
#define WGC_CONTRACT_CONFIG_INJECT_H
// Forced into a separately compiled test-only backend object. Never used when
// building the SDK. Ordinary sodium declarations retain their exact C types.
#define sodium_memzero contract_sodium_memzero
#define sodium_init contract_sodium_init
#define randombytes_stir contract_randombytes_stir
#define randombytes_buf contract_randombytes_buf
#endif
