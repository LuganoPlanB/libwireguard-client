// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "probe_bridge.h"
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <memory>
#include <mutex>

struct Channel {
    bool entered = false, cancelled = false;
    int active = 0, cancels = 0, closes = 0;
};
struct State {
    std::mutex mutex;
    std::condition_variable changed;
    Channel tun, bind;
    std::atomic<bool> failed{false};
};
static int wait_for_cancel(State &state, Channel &channel) noexcept
{
    try {
        std::unique_lock lock(state.mutex);
        channel.entered = true;
        ++channel.active;
        state.changed.notify_all();
        state.changed.wait(lock, [&] { return channel.cancelled; });
        --channel.active;
        return -1;
    } catch (...) { state.failed = true; return -1; }
}
static void cancel(State &state, Channel &channel) noexcept
{
    try {
        std::lock_guard lock(state.mutex);
        channel.cancelled = true;
        ++channel.cancels;
        state.changed.notify_all();
    } catch (...) { state.failed = true; }
}
static void close(State &state, Channel &channel) noexcept
{
    try {
        std::lock_guard lock(state.mutex);
        if (channel.active != 0 || !channel.cancelled) state.failed = true;
        ++channel.closes;
    } catch (...) { state.failed = true; }
}
// The C bridge assigns this exact C function signature to wg_tun_ops_t::read.
extern "C" int tun_read(void *ctx, uint8_t **bufs, int *sizes, int count, int offset) noexcept
{
    auto &state = *static_cast<State *>(ctx);
    if (!bufs || !sizes || count != 1 || offset < 0) { state.failed = true; return -1; }
    return wait_for_cancel(state, state.tun);
}
extern "C" void tun_cancel(void *ctx) noexcept { auto &s = *static_cast<State *>(ctx); cancel(s, s.tun); }
extern "C" void tun_close(void *ctx) noexcept { auto &s = *static_cast<State *>(ctx); close(s, s.tun); }
extern "C" int bind_recv(void *ctx) noexcept { auto &s = *static_cast<State *>(ctx); return wait_for_cancel(s, s.bind); }
extern "C" void bind_cancel(void *ctx) noexcept { auto &s = *static_cast<State *>(ctx); cancel(s, s.bind); }
extern "C" void bind_close(void *ctx) noexcept { auto &s = *static_cast<State *>(ctx); close(s, s.bind); }

static int run()
{
    if (std::strcmp(probe_sodium_version(), "1.0.23") != 0) return 1;
    for (int cycle = 0; cycle != 3; ++cycle) {
        State state;
        const probe_callbacks callbacks{tun_read, tun_cancel, tun_close, bind_recv, bind_cancel, bind_close, &state};
        probe_device *raw = nullptr;
        if (probe_device_new(&raw, &callbacks) != 0) return 2;
        std::unique_ptr<probe_device, decltype(&probe_device_close)> device(raw, probe_device_close);
        if (probe_device_up(device.get()) != 0) return 3;
        {
            std::unique_lock lock(state.mutex);
            if (!state.changed.wait_for(lock, std::chrono::seconds(3), [&] {
                    return state.tun.entered && state.bind.entered;
                })) return 4;
        }
        device.reset();
        if (state.failed || state.tun.active || state.bind.active || state.tun.closes != 1 ||
            state.bind.closes != 1 || state.tun.cancels < 1 || state.bind.cancels < 1) return 5;
    }
    std::puts("C++20 via independent C bridge: both callbacks blocked, cancelled, joined before close; 3 cycles passed");
    return 0;
}
int main()
{
    try { return run(); }
    catch (...) { return 6; }
}
