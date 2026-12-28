// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_BIND_HPP
#define WGC_BIND_HPP
#include "internal/runtime.hpp"
#include <memory>

namespace wgc {
// Engine-only adapter. Preopen before wg_device_up (which ignores open errors).
// Address-stable through all callbacks. Cancel wakes without freeing; engine
// joins workers before its close callback. Owner destruction requires quiescence.
class Bind {
public:
    Bind() noexcept;
    ~Bind();
    Bind(const Bind&) = delete;
    Bind& operator=(const Bind&) = delete;
    [[nodiscard]] Status open(Endpoint) noexcept;
    [[nodiscard]] const void* vendor_ops() const noexcept;
    [[nodiscard]] Status status() const noexcept;
    void cancel() noexcept;
    void close() noexcept; // after engine join; idempotent
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
}
#endif
