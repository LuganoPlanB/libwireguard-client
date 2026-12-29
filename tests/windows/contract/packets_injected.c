// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Isolated C allocation boundary for the original packet rollback fixture.
#include <stdlib.h>
void* __wrap_calloc(size_t, size_t);
void __wrap_free(void*);
#define calloc __wrap_calloc
#define free __wrap_free
#include "../../../src/packets_bridge.c"
