// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "quiescence.hpp"
#include <cstdio>

int main() {
    if (!test_quiescence::warm_runtime()) return 1;
    const auto baseline = test_quiescence::tasks();
    std::atomic<bool> ready{}, release{};
    std::thread held([&] {
        ready = true;
        while (!release.load()) std::this_thread::sleep_for(std::chrono::milliseconds(1));
    });
    while (!ready.load()) std::this_thread::yield();
    const auto begin = std::chrono::steady_clock::now();
    const bool incorrectly_settled = test_quiescence::tasks_settled(baseline);
    const auto elapsed = std::chrono::steady_clock::now() - begin;
    release = true;
    held.join();
    if (incorrectly_settled || elapsed < std::chrono::seconds(2) ||
        elapsed > std::chrono::seconds(4) || !test_quiescence::tasks_settled(baseline)) return 1;
    std::puts("PASS live thread rejected at bounded deadline; joined task returns to exact baseline");
    return 0;
}
