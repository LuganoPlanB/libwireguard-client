// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#define main probe_engine_main
#include "../../../cmake/probes/device_cpp.cpp"
#undef main
extern "C" int probe_stack(void);
extern "C" int probe_collision(void);
int main()
{
    if (probe_collision() != 0 || probe_stack() != 0) return 10;
    int result = probe_engine_main();
    if (probe_collision() != 0) return 11;
    return result;
}
