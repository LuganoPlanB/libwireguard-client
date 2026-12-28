// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "smoke.h"

static_assert(__cplusplus >= 202002L, "C++20 is required");

int main()
{
    return wgc_preflight_smoke();
}
