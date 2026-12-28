// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "smoke.h"

_Static_assert(__STDC_VERSION__ >= 201710L, "C17 is required");

int main(void)
{
    return wgc_preflight_smoke();
}
