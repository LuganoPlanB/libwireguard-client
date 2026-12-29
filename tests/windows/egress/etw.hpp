// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_OWNED_EGRESS_ETW_HPP
#define WGC_OWNED_EGRESS_ETW_HPP
#include <memory>
#include <span>
#include <windows.h>
// Scoped lifecycle/endpoint observations from user-mode providers, never AFD,
// kernel or service tracing. Each instance has one immutable owned-PID filter.
class OwnedEtw final {
public:
    OwnedEtw();
    ~OwnedEtw();
    void start();
    void live(std::span<const DWORD>);
    void finish();
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
#endif
