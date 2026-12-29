// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#ifndef WGC_CONTRACT_TEARDOWN_HPP
#define WGC_CONTRACT_TEARDOWN_HPP
// Included only by the isolated lifecycle teardown consumer, after Fixture.
namespace {
struct TeardownGate {
    std::mutex mutex; std::condition_variable changed;
    bool entered{}, released{}, expired{};
    void hold() noexcept {
        std::unique_lock lock(mutex); entered = true; changed.notify_all();
        expired = !changed.wait_for(lock, 3s, [&] { return released; });
    }
    bool await() { std::unique_lock lock(mutex); return changed.wait_for(lock, 2s, [&] { return entered; }); }
    void release() noexcept { std::lock_guard lock(mutex); released = true; changed.notify_all(); }
} submit_gate, tun_gate;
std::atomic<wgc::Owner*> observed_owner{};
wgc::OwnerCallbacks observed_hooks{};
std::atomic<bool> fail_ready{}, hold_submit{}, proxy_tun{}, engine_closed{}, late_stop{}, deny_cleanup_new{};
std::atomic<bool> gate_wait_fault{}, gate_signal_fault{}, gate_clock_fault{};
std::atomic<unsigned> teardown_callbacks{}, submits{}, gate_waits{}, tun_entered{}, gap_reads{};
std::atomic<std::uint64_t> clock_gap{};
std::atomic<bool> resumed{}, self_denied{};
wgc_tunnel* current_handle{};
template<class Predicate> bool teardown_until(Predicate predicate) {
    const auto limit = std::chrono::steady_clock::now() + 2s;
    while (!predicate() && std::chrono::steady_clock::now() < limit) std::this_thread::yield();
    return predicate();
}
void teardown_command(void*, std::uint64_t token, wgc::Status status, std::span<const std::byte>) {
    if (status != wgc::Status::ok) return;
    if (token == 1) {
        std::array<std::byte, 20> bytes{}; wgc::Packet packet;
        require(wgc::Packet::copy(bytes, 1420, packet) == wgc::Status::ok, "held submit packet");
        (void)observed_hooks.transmit(observed_hooks.context, std::move(packet));
    } else if (token == 2) require(lifetime_seed_pcbs() == 0, "seed native PCB lists");
    else if (token == 3) require(observed_owner.load()->schedule(60000, 99) == wgc::Status::ok, "old native owner timer");
    else if (token == 4) self_denied = wgc_close(current_handle) == WGC_INVALID && wgc_cancel(current_handle) == WGC_INVALID;
    else if (token == 5) resumed = true;
    ++teardown_callbacks;
}
void teardown_post(std::uint64_t token) {
    require(observed_owner && observed_owner.load()->post({token, {}, {UINT64_MAX}, {}}) == wgc::Status::ok, "native teardown command");
}
void teardown_case(Fixture& f, std::wstring_view mode) {
    std::string name; for (const auto byte : mode) name.push_back(static_cast<char>(byte));
    if (mode == L"readiness") {
        fail_ready = true; wgc_tunnel* output = reinterpret_cast<wgc_tunnel*>(1);
        require(wgc_open(&f.values.config, &output) == WGC_CLOSED && !output, "owner readiness failure publishes no handle");
        fail_ready = false;
        Tunnel recovered; require(wgc_open(&f.values.config, &recovered.value) == WGC_OK && wgc_close(recovered.value) == WGC_OK, "readiness rollback frees slot");
    } else {
        proxy_tun = mode == L"delayed";
        Tunnel tunnel; require(wgc_open(&f.values.config, &tunnel.value) == WGC_OK, "native teardown open");
        current_handle = tunnel.value;
        const auto freed = snapshots_freed.load();
        if (mode.starts_with(L"gate")) {
            hold_submit = true; const auto old_hooks = observed_hooks; teardown_post(1);
            require(submit_gate.await(), "owner entered real submit boundary");
            gate_wait_fault = mode == L"gate-wait"; gate_signal_fault = mode == L"gate-signal"; gate_clock_fault = mode == L"gate-clock";
            const bool fault = gate_wait_fault || gate_signal_fault || gate_clock_fault;
            std::atomic<bool> done{}; wgc_error result = WGC_INTERNAL;
            std::thread closer([&] { result = wgc_close(tunnel.value); done = true; });
            struct Join { std::thread& thread; ~Join() { submit_gate.release(); if (thread.joinable()) thread.join(); } } join{closer};
            require(teardown_until([] { return gate_waits.load() != 0; }) && !done, "close drains admitted submit before freeing context");
            submit_gate.release(); closer.join();
            require(result == (fault ? WGC_INTERNAL : WGC_OK) && !submit_gate.expired, "gate failure mapping retains quiescence");
            hold_submit = false; gate_wait_fault = false; gate_signal_fault = false; gate_clock_fault = false;
            Tunnel next; require(wgc_open(&f.values.config, &next.value) == WGC_OK, "reopen after drained gate");
            const auto before = submits.load();
            require(old_hooks.transmit(old_hooks.context, {}) == wgc::Status::closed && submits == before, "old generation rejected before engine submit");
            require(wgc_close(next.value) == WGC_OK, "new generation close");
        } else if (mode == L"delayed") {
            require(teardown_until([] { return tun_entered.load() != 0; }), "native TUN callback entry");
            std::atomic<bool> done{}; wgc_error result = WGC_INTERNAL;
            std::thread closer([&] { result = wgc_close(tunnel.value); done = true; });
            struct Join { std::thread& thread; ~Join() { tun_gate.release(); if (thread.joinable()) thread.join(); } } join{closer};
            require(tun_gate.await() && !done, "close retains canceled callback context through join");
            wgc_tunnel* extra{}; require(wgc_open(&f.values.config, &extra) == WGC_BUSY && !extra, "held callback retains process slot");
            tun_gate.release(); closer.join(); proxy_tun = false;
            require(result == WGC_OK && !tun_gate.expired, "delayed callback joined");
        } else if (mode == L"stack" || mode == L"suspend" || mode == L"self") {
            teardown_post(mode == L"self" ? 4 : mode == L"suspend" ? 3 : 2);
            require(teardown_until([] { return teardown_callbacks.load() != 0; }), "native owner setup callback");
            if (mode == L"self") require(self_denied, "owner self close and cancel denied");
            if (mode == L"suspend") {
                clock_gap = 60ULL * 24 * 60 * 60 * 1000000000ULL; teardown_post(5);
                require(teardown_until([] { return gap_reads.load() > 0 && resumed.load(); }), "owner observes suspend gap and resumes");
                require(wgc_cancel(tunnel.value) == WGC_OK, "suspend cancellation");
            }
            require(wgc_close(tunnel.value) == WGC_OK && lifetime_pcb_count() == 0, "owner cleanup purges all PCB lists");
            const auto callbacks = teardown_callbacks.load();
            Tunnel next; require(wgc_open(&f.values.config, &next.value) == WGC_OK && lifetime_pcb_count() == 0 && teardown_callbacks == callbacks,
                "old PCB or timer cannot enter new generation");
            require(wgc_close(next.value) == WGC_OK, "fresh stack closes"); clock_gap = 0;
        } else if (mode == L"loss" || mode == L"late-loss") {
            wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
            if (mode == L"loss") {
                engine_closed = true;
                require(wgc_status(tunnel.value, &status) == WGC_OK && status.terminal_error == WGC_CLOSED, "native engine status failure retained");
                require(wgc_cancel(tunnel.value) == WGC_OK, "cancel after terminal failure");
            } else late_stop = true;
            require(wgc_close(tunnel.value) == WGC_CLOSED && wgc_status(tunnel.value, &status) == WGC_OK && status.terminal_error == WGC_CLOSED,
                "terminal cause retained through joined engine stop");
            engine_closed = false; late_stop = false;
        } else if (mode == L"cleanup-pressure") {
            deny_cleanup_new = true; const auto result = wgc_close(tunnel.value); deny_cleanup_new = false;
            require(result == WGC_OK, "close requires no successful new C++ allocation");
        } else throw std::runtime_error("unknown teardown case");
        require(snapshots_freed > freed && wipe_failures == 0, "native teardown wipes key snapshot before slot reuse");
        Tunnel recovered; require(wgc_open(&f.values.config, &recovered.value) == WGC_OK && wgc_close(recovered.value) == WGC_OK, "teardown recovery opens and closes");
    }
    std::printf("RESULT teardown case=%s passed=1 failed=0 skipped=0\n", name.c_str());
}
}
extern "C" wgc::Status contract_teardown_start(wgc::Owner* owner, const wgc::ConfigView& config, wgc::OwnerCallbacks hooks) noexcept {
    observed_owner = owner; observed_hooks = hooks; hooks.command = teardown_command; return owner->start(config, hooks);
}
extern "C" bool contract_teardown_ready(const wgc::Owner* owner) noexcept { return !fail_ready && owner->ready(); }
extern "C" wgc::Status contract_teardown_submit(wgc::Engine* engine, wgc::Packet packet) noexcept {
    ++submits; if (hold_submit) submit_gate.hold(); return engine->submit(std::move(packet));
}
extern "C" wgc::Status contract_teardown_status(const wgc::Engine* engine) noexcept {
    return engine_closed ? wgc::Status::closed : engine->status();
}
extern "C" wgc::Status contract_teardown_stop(wgc::Engine* engine) noexcept {
    const auto result = engine->stop(); return late_stop ? wgc::Status::closed : result;
}
extern "C" void contract_teardown_event(wgc::platform::Event*) noexcept {}
extern "C" wgc::Status contract_teardown_wait(wgc::platform::Event* event, wgc::Deadline deadline, const wgc::platform::Cancellation& cancel) noexcept {
    ++gate_waits; return gate_wait_fault ? wgc::Status::system_error : event->wait(deadline, cancel);
}
extern "C" wgc::Status contract_teardown_signal(wgc::platform::Event* event) noexcept {
    const auto result = event->signal(); return gate_signal_fault ? wgc::Status::system_error : result;
}
extern "C" wgc::Status contract_teardown_clock(const wgc::platform::Clock* clock, wgc::Deadline& out) noexcept {
    ++gate_waits; return gate_clock_fault ? wgc::Status::system_error : clock->now(out);
}
extern "C" int contract_native_clock(std::uint64_t* out) noexcept {
    if (clock_gap && wgc::Owner::on_stack_thread()) {
        wgc::Deadline sample; if (wgc::platform::windows_detail::monotonic(sample) != wgc::Status::ok) return -1;
        *out = sample.nanoseconds + clock_gap.load(); ++gap_reads; return 1;
    }
    return 0;
}
extern "C" int contract_native_wait() noexcept { return 0; }
extern "C" void contract_native_lock_before() noexcept {}
extern "C" void contract_native_lock_after() noexcept {}
extern "C" const void* contract_teardown_tun(const void* tun) { return proxy_tun ? lifetime_proxy_tun(tun) : tun; }
extern "C" void lifetime_before_tun_read(void) { ++tun_entered; }
extern "C" void lifetime_after_tun_read(void) { if (proxy_tun) tun_gate.hold(); }
#endif
