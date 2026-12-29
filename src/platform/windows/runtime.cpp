// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "native.hpp"
#include <atomic>
#include <cerrno>
#include <exception>
#include <new>
#include <process.h>

namespace wgc::platform {
using namespace windows_detail;
struct Clock::Impl {};
Clock::Clock() noexcept = default;
Clock::~Clock() = default;
Clock::Clock(Clock&&) noexcept = default;
Clock& Clock::operator=(Clock&&) noexcept = default;
Status Clock::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    Deadline sample;
    const auto status = monotonic(sample);
    if (status != Status::ok) return status;
    impl_.reset(new (std::nothrow) Impl);
    return impl_ ? Status::ok : Status::exhausted;
}
Status Clock::now(Deadline& out) const noexcept {
    out = {};
    return impl_ ? monotonic(out) : Status::closed;
}
Status wall_time(WallTime& out) noexcept {
    FILETIME time{};
    ::GetSystemTimePreciseAsFileTime(&time);
    const auto ticks = (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
    out = unix_time(ticks);
    return Status::ok;
}

struct Thread::Impl {
    Handle handle;
    unsigned id{};
    ThreadEntry entry{};
    void* context{};
    bool failed{}; // Published by the thread's signaled handle and join.
    static unsigned __stdcall run(void* context) noexcept {
        auto& self = *static_cast<Impl*>(context);
        try { self.entry(self.context); } catch (...) { self.failed = true; }
        return 0;
    }
};
Thread::Thread() noexcept = default;
Thread::~Thread() {
    (void)join();
    // Destruction while still running (including self-destruction) violates
    // ownership; never free the context from underneath the worker.
    if (impl_) std::terminate();
}
Thread::Thread(Thread&&) noexcept = default;
Thread& Thread::operator=(Thread&& other) noexcept {
    if (this != &other) {
        (void)join();
        if (!impl_) impl_ = std::move(other.impl_);
    }
    return *this;
}
Status Thread::start(ThreadEntry entry, void* context) noexcept {
    if (impl_ || !entry) return Status::invalid_argument;
    auto candidate = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!candidate) return Status::exhausted;
    candidate->entry = entry;
    candidate->context = context;
    const auto handle = ::_beginthreadex(nullptr, 0, &Impl::run, candidate.get(), 0, &candidate->id);
    if (!handle) {
        switch (errno) {
        case EAGAIN: case ENOMEM: return Status::exhausted;
        case EACCES: return Status::denied;
        case EINVAL: return Status::invalid_argument;
        default: return Status::system_error;
        }
    }
    candidate->handle = Handle(reinterpret_cast<HANDLE>(handle));
    impl_ = std::move(candidate);
    return Status::ok;
}
Status Thread::join() noexcept {
    if (!impl_) return Status::ok;
    auto result = ::WaitForSingleObject(impl_->handle.get(), 0);
    if (result == WAIT_TIMEOUT) {
        // IDs may be reused after termination while our handle is still open.
        // Only a live worker with this ID can be joining itself.
        if (::GetCurrentThreadId() == impl_->id) return Status::invalid_argument;
        result = ::WaitForSingleObject(impl_->handle.get(), INFINITE);
    }
    if (result != WAIT_OBJECT_0)
        return result == WAIT_FAILED ? error(::GetLastError()) : Status::system_error;
    const bool failed = impl_->failed;
    impl_.reset();
    return failed ? Status::system_error : Status::ok;
}

struct Mutex::Impl {
    SRWLOCK mutex = SRWLOCK_INIT;
    std::atomic<DWORD> owner{0};
};
Mutex::Mutex() noexcept = default;
Mutex::~Mutex() = default;
Mutex::Mutex(Mutex&&) noexcept = default;
Mutex& Mutex::operator=(Mutex&&) noexcept = default;
Status Mutex::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    impl_.reset(new (std::nothrow) Impl);
    return impl_ ? Status::ok : Status::exhausted;
}
Status Mutex::lock() noexcept {
    if (!impl_) return Status::closed;
    const auto caller = ::GetCurrentThreadId();
    if (impl_->owner.load(std::memory_order_relaxed) == caller) return Status::invalid_argument;
    ::AcquireSRWLockExclusive(&impl_->mutex);
    impl_->owner.store(caller, std::memory_order_relaxed);
    return Status::ok;
}
Status Mutex::try_lock() noexcept {
    if (!impl_) return Status::closed;
    if (!::TryAcquireSRWLockExclusive(&impl_->mutex)) return Status::exhausted;
    impl_->owner.store(::GetCurrentThreadId(), std::memory_order_relaxed);
    return Status::ok;
}
void Mutex::unlock() noexcept {
    if (!impl_ || impl_->owner.load(std::memory_order_relaxed) != ::GetCurrentThreadId()) return;
    impl_->owner.store(0, std::memory_order_relaxed);
    ::ReleaseSRWLockExclusive(&impl_->mutex);
}

Cancellation::Cancellation() noexcept = default;
Cancellation::~Cancellation() = default;
Cancellation::Cancellation(Cancellation&&) noexcept = default;
Cancellation& Cancellation::operator=(Cancellation&&) noexcept = default;
Status Cancellation::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    auto candidate = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!candidate) return Status::exhausted;
    candidate->wake = Handle(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!candidate->wake.get()) return error(::GetLastError());
    impl_ = std::move(candidate);
    return Status::ok;
}
void Cancellation::request() noexcept {
    if (!impl_) return;
    impl_->requested.store(true, std::memory_order_release);
    // Never reset this manual-reset event: every associated waiter must wake,
    // including waits registered after the request and repeated requests.
    (void)::SetEvent(impl_->wake.get());
}
bool Cancellation::requested() const noexcept {
    return impl_ && impl_->requested.load(std::memory_order_acquire);
}

struct Event::Impl {
    Handle wake;
    // The atomic bit publishes C++ data; the auto-reset event is only a wake.
    // Native wakes may coalesce or outlive consumption of the pending bit.
    std::atomic<bool> pending{false};
};
Event::Event() noexcept = default;
Event::~Event() = default;
Event::Event(Event&&) noexcept = default;
Event& Event::operator=(Event&&) noexcept = default;
Status Event::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    auto candidate = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!candidate) return Status::exhausted;
    candidate->wake = Handle(::CreateEventW(nullptr, FALSE, FALSE, nullptr));
    if (!candidate->wake.get()) return error(::GetLastError());
    impl_ = std::move(candidate);
    return Status::ok;
}
Status Event::signal() noexcept {
    if (!impl_) return Status::closed;
    impl_->pending.store(true, std::memory_order_release);
    return ::SetEvent(impl_->wake.get()) ? Status::ok : error(::GetLastError());
}
Status Event::wait(Deadline deadline, const Cancellation& cancel) noexcept {
    if (!impl_) return Status::closed;
    if (!cancel.impl_) return Status::invalid_argument;
    for (;;) {
        if (cancel.requested()) return Status::cancelled;
        // Drain a stale wake before observing the pending bit. A concurrent
        // signal either publishes a visible bit or leaves a native wake for
        // the next blocking wait, closing the check-to-registration window.
        const auto drained = ::WaitForSingleObject(impl_->wake.get(), 0);
        if (drained != WAIT_OBJECT_0 && drained != WAIT_TIMEOUT)
            return drained == WAIT_FAILED ? error(::GetLastError()) : Status::system_error;
        if (cancel.requested()) return Status::cancelled;
        if (impl_->pending.exchange(false, std::memory_order_acq_rel)) {
            if (!cancel.requested()) return Status::ok;
            // Cancellation won; retain the unconsumed signal for a fresh token.
            impl_->pending.store(true, std::memory_order_release);
            (void)::SetEvent(impl_->wake.get());
            return Status::cancelled;
        }
        DWORD milliseconds{};
        const auto status = timeout(deadline, milliseconds);
        if (status != Status::ok) return status;
        if (!milliseconds) return cancel.requested() ? Status::cancelled : Status::timed_out;
        const HANDLE handles[]{cancel.impl_->wake.get(), impl_->wake.get()};
        const auto result = ::WaitForMultipleObjects(2, handles, FALSE, milliseconds);
        if (result != WAIT_OBJECT_0 && result != WAIT_OBJECT_0 + 1 && result != WAIT_TIMEOUT)
            return result == WAIT_FAILED ? error(::GetLastError()) : Status::system_error;
        // Reobserve predicates after timeout, readiness or a spurious wake.
        // No relative interval is reused after scheduling delays.
    }
}
} // namespace wgc::platform
