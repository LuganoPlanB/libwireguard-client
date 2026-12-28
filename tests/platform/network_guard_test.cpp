// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network_guard.hpp"
extern "C" int socket(int, int, int);
int main() {
    // Deliberate direct API attempt is intercepted, never reaches the host.
    const auto result = socket(2, 2, 0);
    return result == -1 && network_attempts() == 1 ? 0 : 1;
}
