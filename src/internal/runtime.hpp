// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_RUNTIME_HPP
#define WGC_INTERNAL_RUNTIME_HPP
#include "types.hpp"
#include <memory>
#include <span>
#include <utility>

namespace wgc::platform {
inline constexpr std::size_t maximum_datagram = 65507;
struct WallTime { std::int64_t seconds{}; std::uint32_t nanoseconds{}; };
// Unix realtime, for protocol timestamps only. Never convert to a deadline.
[[nodiscard]] Status wall_time(WallTime& out) noexcept;

class Clock {
public:
    Clock() noexcept;
    ~Clock();
    Clock(Clock&&) noexcept;
    Clock& operator=(Clock&&) noexcept;
    Clock(const Clock&) = delete;
    Clock& operator=(const Clock&) = delete;
    [[nodiscard]] Status initialize() noexcept;
    [[nodiscard]] Status now(Deadline& out) const noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

using ThreadEntry = void (*)(void*);
class Thread {
public:
    Thread() noexcept;
    ~Thread(); // join; caller must first release/cancel everything entry waits on
    Thread(Thread&&) noexcept;
    Thread& operator=(Thread&&) noexcept;
    Thread(const Thread&) = delete;
    Thread& operator=(const Thread&) = delete;
    // Copies entry/context values; context must survive join. Entry exceptions
    // are contained at the worker boundary and reported as system_error by join.
    [[nodiscard]] Status start(ThreadEntry, void* context) noexcept;
    [[nodiscard]] Status join() noexcept; // empty is ok; never join self
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Mutex {
public:
    Mutex() noexcept;
    ~Mutex();
    Mutex(Mutex&&) noexcept;
    Mutex& operator=(Mutex&&) noexcept;
    Mutex(const Mutex&) = delete;
    Mutex& operator=(const Mutex&) = delete;
    [[nodiscard]] Status initialize() noexcept;
    [[nodiscard]] Status lock() noexcept;
    // One nonwaiting attempt. Busy (including self-owned) returns exhausted.
    [[nodiscard]] Status try_lock() noexcept;
    void unlock() noexcept; // owning thread only
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Lock {
public:
    Lock() noexcept = default;
    ~Lock() { if (mutex_) mutex_->unlock(); }
    Lock(Lock&& other) noexcept : mutex_(std::exchange(other.mutex_, nullptr)) {}
    Lock& operator=(Lock&& other) noexcept {
        if (this != &other) {
            if (mutex_) mutex_->unlock();
            mutex_ = std::exchange(other.mutex_, nullptr);
        }
        return *this;
    }
    Lock(const Lock&) = delete;
    Lock& operator=(const Lock&) = delete;
    [[nodiscard]] static Status acquire(Mutex& mutex, Lock& out) noexcept {
        if (out.mutex_) return Status::invalid_argument;
        const auto status = mutex.lock();
        if (status == Status::ok) out.mutex_ = &mutex;
        return status;
    }
    [[nodiscard]] static Status try_acquire(Mutex& mutex, Lock& out) noexcept {
        if (out.mutex_) return Status::invalid_argument;
        const auto status = mutex.try_lock();
        if (status == Status::ok) out.mutex_ = &mutex;
        return status;
    }
private:
    Mutex* mutex_{};
};

class Cancellation {
public:
    Cancellation() noexcept;
    ~Cancellation();
    Cancellation(Cancellation&&) noexcept;
    Cancellation& operator=(Cancellation&&) noexcept;
    Cancellation(const Cancellation&) = delete;
    Cancellation& operator=(const Cancellation&) = delete;
    [[nodiscard]] Status initialize() noexcept;
    void request() noexcept; // sticky, idempotent; wakes every associated wait
    [[nodiscard]] bool requested() const noexcept;
private:
    friend class Event;
    friend class Udp;
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Event {
public:
    Event() noexcept;
    ~Event();
    Event(Event&&) noexcept;
    Event& operator=(Event&&) noexcept;
    Event(const Event&) = delete;
    Event& operator=(const Event&) = delete;
    [[nodiscard]] Status initialize() noexcept;
    [[nodiscard]] Status signal() noexcept;
    // One waiter; auto-reset/coalescing. Wake-before-wait persists. Priority:
    // cancellation, then pending signal, then deadline. Spurious wake is hidden.
    [[nodiscard]] Status wait(Deadline, const Cancellation&) noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

class Udp {
public:
    Udp() noexcept;
    ~Udp();
    Udp(Udp&&) noexcept;
    Udp& operator=(Udp&&) noexcept;
    Udp(const Udp&) = delete;
    Udp& operator=(const Udp&) = delete;
    // Immutable numeric peer; no generic connect, host DNS or send destination.
    [[nodiscard]] Status open(Endpoint peer) noexcept;
    [[nodiscard]] Status local_port(std::uint16_t& out) const noexcept;
    [[nodiscard]] Status send(std::span<const std::byte>) noexcept;
    // One receiver, concurrent send allowed. Never retains either span.
    // Success: count is full datagram length. Short buffer: consumes/drops whole
    // datagram, buffer unchanged, count is required length. Other errors: count 0.
    // invalid_datagram means a malformed frame was consumed. A failed native
    // call (including invalid_argument) never reports this discard status.
    [[nodiscard]] Status receive(std::span<std::byte>, std::size_t& count,
                                 Deadline, const Cancellation&) noexcept;
    // Caller requests cancellation and joins receiver/senders before close.
    void close() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace wgc::platform
#endif
