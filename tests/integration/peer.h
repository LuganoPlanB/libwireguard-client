// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_PEER_H
#define WGC_TEST_PEER_H
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct test_identity { uint8_t private_key[32], public_key[32]; } test_identity;
int test_identity_generate(test_identity *);
void test_identity_wipe(void *, unsigned long);
/* Separate child owns the peer socket/device, no inherited client resources.
 * Parent receives a numeric port over ready_fd and closes stop_fd to stop. */
int test_peer_run(const test_identity *server, const uint8_t client_public[32],
                  const uint8_t *psk, int ready_fd, int stop_fd, int silent);
#ifdef __cplusplus
}
#endif
#endif
