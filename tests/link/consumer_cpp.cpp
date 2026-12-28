// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "consumer_probe.h"
#include <span>
#include <array>
static_assert(__cplusplus >= 202002L);
int main() noexcept {
    std::array<unsigned char, 4> owned{};
    const std::span<unsigned char> borrowed{owned};
    return borrowed.size() == 4 ? exercise_bundle() : 1;
}
