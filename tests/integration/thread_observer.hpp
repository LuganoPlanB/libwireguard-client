// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_THREAD_OBSERVER_HPP
#define WGC_TEST_THREAD_OBSERVER_HPP
#include <cstddef>
#include <cstdint>
#include <pthread.h>
namespace thread_observer {
struct Counts { std::uint64_t created{}, joined{}, failed_creates{}, join_errors{}, unknown_joins{}, active{}; };
int create(pthread_t*, const pthread_attr_t*, void*(*)(void*), void*) noexcept;
int rejected_create(int) noexcept;
Counts counts() noexcept;
bool all_joined() noexcept;
// First proves successful creates matched successful native joins. Only then
// may /proc visibility settle; it never joins a missing worker on this path.
bool proc_baseline(std::size_t expected, const char* stage);
bool missing_join_control();
}
#endif
