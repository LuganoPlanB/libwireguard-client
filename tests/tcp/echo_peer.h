// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_ECHO_PEER_H
#define WGC_TEST_ECHO_PEER_H
#include "../integration/peer.h"
#ifdef __cplusplus
extern "C" {
#endif
int echo_peer_run(const test_identity*, const uint8_t client_public[32], int ready, int stop, int reorder);
#ifdef __cplusplus
}
#endif
#endif
