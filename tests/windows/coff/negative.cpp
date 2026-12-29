// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <string>
#include "probe_bridge.h"
extern "C" int probe_stack(void);
extern "C" int probe_collision(void);
int main(int argc, char **)
{
    /* Preserve an engine reference without starting workers in the link-control
     * executable. The ordinary consumers exercise callbacks and teardown. */
    if (argc == 9999) {
        probe_device *device = nullptr;
        return probe_device_new(&device, nullptr);
    }
    return probe_stack() != 0 || probe_collision() != 0;
}
