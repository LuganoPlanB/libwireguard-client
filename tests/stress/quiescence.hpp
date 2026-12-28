// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_QUIESCENCE_HPP
#define WGC_TEST_QUIESCENCE_HPP
#include <atomic>
#include <chrono>
#include <filesystem>
#include <string>
#include <thread>
#include <sys/syscall.h>
#include <unistd.h>
namespace test_quiescence {
inline std::size_t tasks() {
    std::size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator("/proc/self/task")) { (void)entry; ++count; }
    return count;
}
inline bool warm_runtime() {
    std::atomic<long> tid{};
    std::thread([&] { tid = ::syscall(SYS_gettid); }).join();
    const auto path = std::filesystem::path("/proc/self/task") / std::to_string(tid.load());
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (std::filesystem::exists(path)) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}
// pthread_join has completed before this call. Linux can briefly retain the
// joined task in procfs. Wait only for that observation to reach the original
// exact count; never retry the workload or relax allocation/descriptor checks.
inline bool tasks_settled(std::size_t expected) {
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    while (tasks() != expected) {
        if (std::chrono::steady_clock::now() >= deadline) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    return true;
}
}
#endif
