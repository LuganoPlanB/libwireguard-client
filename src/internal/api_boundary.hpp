// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_API_BOUNDARY_HPP
#define WGC_INTERNAL_API_BOUNDARY_HPP
#include "wireguard_client.h"
#include <new>
#include <type_traits>

namespace wgc::boundary {
// Reset is local output cleanup only, never resource acquisition or a callback.
// Callers validate versioned storage before passing a reset for its payload.
template<class Operation, class Reset>
[[nodiscard]] wgc_error call(Operation&& operation, Reset&& reset) noexcept {
    static_assert(noexcept(reset()), "output cleanup must be nonthrowing");
    reset();
    wgc_error result;
    try {
        result = operation();
    } catch (const std::bad_alloc&) {
        result = WGC_RESOURCE;
    } catch (...) {
        result = WGC_INTERNAL;
    }
    if (result != WGC_OK) reset();
    return result;
}

// The integration supplies the exact vendor error and a nonthrowing owner
// failure sink. That sink closes admission and wakes waiters; never fall back.
template<class Operation, class Failure, class Result>
[[nodiscard]] Result callback(Operation&& operation, Failure&& failure,
                              Result failed_result) noexcept {
    static_assert(std::is_integral_v<Result>);
    static_assert(noexcept(failure(WGC_INTERNAL)), "failure signaling must not throw");
    Result result = failed_result;
    const auto error = call([&] {
        result = operation();
        return WGC_OK;
    }, []() noexcept {});
    if (error != WGC_OK) failure(error);
    return result;
}

template<class Operation, class Failure>
void worker(Operation&& operation, Failure&& failure) noexcept {
    static_assert(noexcept(failure(WGC_INTERNAL)), "failure signaling must not throw");
    const auto error = call([&] {
        operation();
        return WGC_OK;
    }, []() noexcept {});
    if (error != WGC_OK) failure(error);
}
} // namespace wgc::boundary
#endif
