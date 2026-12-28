// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "native.hpp"
#include <new>
#include <pthread.h>

namespace wgc::platform {
using namespace linux_detail;
struct Clock::Impl {};
Clock::Clock() noexcept = default;
Clock::~Clock() = default;
Clock::Clock(Clock&&) noexcept = default;
Clock& Clock::operator=(Clock&&) noexcept = default;
Status Clock::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    Deadline now;
    const auto status = monotonic(now);
    if (status != Status::ok) return status;
    impl_.reset(new (std::nothrow) Impl);
    return impl_ ? Status::ok : Status::exhausted;
}
Status Clock::now(Deadline& out) const noexcept {
    out = {};
    return impl_ ? monotonic(out) : Status::closed;
}
Status wall_time(WallTime& out) noexcept {
    out = {};
    timespec time{};
    if (::clock_gettime(CLOCK_REALTIME, &time) != 0) return error(errno);
    out.seconds = time.tv_sec;
    out.nanoseconds = static_cast<std::uint32_t>(time.tv_nsec);
    return Status::ok;
}

struct Thread::Impl {
    pthread_t thread{};
    ThreadEntry entry{};
    void* context{};
    bool failed{}; // Published to the joining thread by pthread_join.
    static void* run(void* context) noexcept {
        auto& self = *static_cast<Impl*>(context);
        try { self.entry(self.context); } catch (...) { self.failed = true; }
        return nullptr;
    }
};
Thread::Thread() noexcept = default;
Thread::~Thread() { (void)join(); }
Thread::Thread(Thread&&) noexcept = default;
Thread& Thread::operator=(Thread&& other) noexcept {
    if (this != &other) {
        if (join() == Status::invalid_argument) return *this;
        impl_ = std::move(other.impl_);
    }
    return *this;
}
Status Thread::start(ThreadEntry entry, void* context) noexcept {
    if (impl_ || !entry) return Status::invalid_argument;
    auto candidate = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!candidate) return Status::exhausted;
    candidate->entry = entry; candidate->context = context;
    const int result = ::pthread_create(&candidate->thread, nullptr, &Impl::run, candidate.get());
    if (result != 0) return error(result);
    impl_ = std::move(candidate);
    return Status::ok;
}
Status Thread::join() noexcept {
    if (!impl_) return Status::ok;
    if (::pthread_equal(::pthread_self(), impl_->thread)) return Status::invalid_argument;
    const int result = ::pthread_join(impl_->thread, nullptr);
    if (result != 0) return error(result);
    const bool failed = impl_->failed;
    impl_.reset();
    return failed ? Status::system_error : Status::ok;
}

struct Mutex::Impl {
    pthread_mutex_t mutex{};
    bool initialized{};
    ~Impl() { if (initialized) (void)::pthread_mutex_destroy(&mutex); }
};
Mutex::Mutex() noexcept = default;
Mutex::~Mutex() = default;
Mutex::Mutex(Mutex&&) noexcept = default;
Mutex& Mutex::operator=(Mutex&&) noexcept = default;
Status Mutex::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    auto candidate = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!candidate) return Status::exhausted;
    pthread_mutexattr_t attributes{};
    int result = ::pthread_mutexattr_init(&attributes);
    if (result != 0) return error(result);
    result = ::pthread_mutexattr_settype(&attributes, PTHREAD_MUTEX_ERRORCHECK);
    if (result == 0) result = ::pthread_mutex_init(&candidate->mutex, &attributes);
    (void)::pthread_mutexattr_destroy(&attributes);
    if (result != 0) return error(result);
    candidate->initialized = true;
    impl_ = std::move(candidate);
    return Status::ok;
}
Status Mutex::lock() noexcept {
    if (!impl_) return Status::closed;
    const int result = ::pthread_mutex_lock(&impl_->mutex);
    return result == 0 ? Status::ok : error(result);
}
Status Mutex::try_lock() noexcept {
    if (!impl_) return Status::closed;
    const int result = ::pthread_mutex_trylock(&impl_->mutex);
    return result == 0 ? Status::ok : result == EBUSY ? Status::exhausted : error(result);
}
void Mutex::unlock() noexcept { if (impl_) (void)::pthread_mutex_unlock(&impl_->mutex); }

Cancellation::Cancellation() noexcept = default;
Cancellation::~Cancellation() = default;
Cancellation::Cancellation(Cancellation&&) noexcept = default;
Cancellation& Cancellation::operator=(Cancellation&&) noexcept = default;
Status Cancellation::initialize() noexcept {
    if (impl_) return Status::invalid_argument;
    auto candidate = std::unique_ptr<Impl>(new (std::nothrow) Impl);
    if (!candidate) return Status::exhausted;
    candidate->wake = Descriptor(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
    if (candidate->wake.get() < 0) return error(errno);
    impl_ = std::move(candidate);
    return Status::ok;
}
void Cancellation::request() noexcept {
    if (!impl_) return;
    impl_->requested.store(true, std::memory_order_release);
    // Keep the descriptor readable forever: every associated waiter sees it.
    (void)notify(impl_->wake.get());
}
bool Cancellation::requested() const noexcept {
    return impl_ && impl_->requested.load(std::memory_order_acquire);
}

struct Event::Impl {
    Descriptor wake;
    // The atomic bit supplies C++ acquire/release visibility; the descriptor
    // supplies wakeup only, and may remain readable after a coalesced signal.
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
    candidate->wake = Descriptor(::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC));
    if (candidate->wake.get() < 0) return error(errno);
    impl_ = std::move(candidate);
    return Status::ok;
}
Status Event::signal() noexcept {
    if (!impl_) return Status::closed;
    impl_->pending.store(true, std::memory_order_release);
    return notify(impl_->wake.get());
}
Status Event::wait(Deadline deadline, const Cancellation& cancel) noexcept {
    if (!impl_) return Status::closed;
    if (!cancel.impl_) return Status::invalid_argument;
    for (;;) {
        if (cancel.requested()) return Status::cancelled;
        std::uint64_t count{};
        const auto read = ::read(impl_->wake.get(), &count, sizeof(count));
        if (read < 0 && errno == EINTR) continue;
        if (read != sizeof(count) && (read >= 0 || errno != EAGAIN)) return Status::system_error;
        if (cancel.requested()) return Status::cancelled;
        if (impl_->pending.exchange(false, std::memory_order_acq_rel)) {
            if (!cancel.requested()) return Status::ok;
            // Cancellation won the race; preserve the unconsumed signal.
            impl_->pending.store(true, std::memory_order_release);
            (void)notify(impl_->wake.get());
            return Status::cancelled;
        }
        int milliseconds{};
        const auto status = timeout(deadline, milliseconds);
        if (status != Status::ok) return status;
        if (milliseconds == 0) return cancel.requested() ? Status::cancelled : Status::timed_out;
        pollfd descriptors[2]{{cancel.impl_->wake.get(), POLLIN, 0}, {impl_->wake.get(), POLLIN, 0}};
        const int result = ::poll(descriptors, 2, milliseconds);
        if (result < 0 && errno != EINTR) return error(errno);
        if (result > 0 && ((descriptors[0].revents | descriptors[1].revents) & (POLLERR | POLLHUP | POLLNVAL)))
            return Status::system_error;
        // Readiness, timeout and EINTR all recheck cancellation, pending signal
        // and the absolute clock in priority order; a spurious wake is hidden.
    }
}
} // namespace wgc::platform
