// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "fake_control.hpp"
#ifndef WGC_TEST_FAKE_RUNTIME
#error "This backend may only be built by the isolated test target"
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <new>
#include <stdexcept>
#include <thread>

namespace {
struct SocketScript { std::deque<wgc::test::SentDatagram> incoming; };
struct SocketSlot { const wgc::platform::Udp* owner{}; SocketScript* script{}; };
struct State {
    std::mutex mutex;
    std::condition_variable changed;
    std::condition_variable observed;
    std::uint64_t now{};
    wgc::platform::WallTime wall{1700000000, 0};
    int fail_after{-1};
    std::size_t waiters{};
    std::atomic<std::size_t> resources{};
    std::array<SocketSlot, 16> sockets{};
    std::vector<wgc::test::SentDatagram> outgoing;
} state;

struct Resource {
    Resource() {
        std::lock_guard lock(state.mutex);
        if (state.fail_after == 0) throw std::bad_alloc();
        if (state.fail_after > 0) --state.fail_after;
        ++state.resources;
    }
    ~Resource() { --state.resources; }
};
struct Waiter {
    Waiter() { ++state.waiters; state.observed.notify_all(); }
    ~Waiter() { --state.waiters; state.observed.notify_all(); }
};
bool same_peer(const wgc::Endpoint& a, const wgc::Endpoint& b) {
    return a.port == b.port && a.address.family == b.address.family &&
           a.address.octets == b.address.octets;
}
bool valid_peer(const wgc::Endpoint& peer) {
    using wgc::AddressFamily;
    if (peer.port == 0 || (peer.address.family != AddressFamily::ipv4 &&
                          peer.address.family != AddressFamily::ipv6)) return false;
    if (std::all_of(peer.address.octets.begin(), peer.address.octets.end(),
                    [](auto byte) { return byte == std::byte{}; })) return false;
    return peer.address.family != AddressFamily::ipv4 ||
           std::all_of(peer.address.octets.begin() + 4, peer.address.octets.end(),
                       [](auto byte) { return byte == std::byte{}; });
}
template<class T> wgc::Status initialize(std::unique_ptr<T>& impl) noexcept {
    if (impl) return wgc::Status::invalid_argument;
    try { impl = std::make_unique<T>(); return wgc::Status::ok; }
    catch (const std::bad_alloc&) { return wgc::Status::exhausted; }
    catch (...) { return wgc::Status::system_error; }
}
} // namespace

namespace wgc::platform {
struct Clock::Impl { Resource resource; };
struct Thread::Impl {
    Resource resource;
    std::thread thread;
    bool failed{};
};
struct Mutex::Impl { Resource resource; bool locked{}; std::thread::id owner; };
struct Cancellation::Impl { Resource resource; std::atomic<bool> requested{}; };
struct Event::Impl { Resource resource; bool pending{}; };
struct Udp::Impl {
    // Two acquisition steps deliberately exercise unwind after partial startup.
    Resource transport;
    Resource receive_queue;
    SocketScript script;
    Endpoint peer;
    explicit Impl(Endpoint value) : peer(value) {}
};

Clock::Clock() noexcept = default;
Clock::~Clock() = default;
Clock::Clock(Clock&&) noexcept = default;
Clock& Clock::operator=(Clock&&) noexcept = default;
Status Clock::initialize() noexcept { return ::initialize(impl_); }
Status Clock::now(Deadline& out) const noexcept {
    out = {};
    if (!impl_) return Status::closed;
    std::lock_guard lock(state.mutex);
    out.nanoseconds = state.now;
    return Status::ok;
}
Status wall_time(WallTime& out) noexcept {
    std::lock_guard lock(state.mutex);
    out = state.wall;
    return Status::ok;
}

Thread::Thread() noexcept = default;
Thread::~Thread() { (void)join(); }
Thread::Thread(Thread&&) noexcept = default;
Thread& Thread::operator=(Thread&& other) noexcept {
    if (this != &other) { (void)join(); impl_ = std::move(other.impl_); }
    return *this;
}
Status Thread::start(ThreadEntry entry, void* context) noexcept {
    if (impl_ || !entry) return Status::invalid_argument;
    try {
        auto next = std::make_unique<Impl>();
        auto* worker = next.get();
        next->thread = std::thread([worker, entry, context] {
            try { entry(context); } catch (...) { worker->failed = true; }
        });
        impl_ = std::move(next);
        return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
      catch (...) { return Status::system_error; }
}
Status Thread::join() noexcept {
    if (!impl_) return Status::ok;
    if (impl_->thread.get_id() == std::this_thread::get_id()) return Status::invalid_argument;
    try {
        if (impl_->thread.joinable()) impl_->thread.join();
        const auto result = impl_->failed ? Status::system_error : Status::ok;
        impl_.reset();
        return result;
    } catch (...) { return Status::system_error; }
}

Mutex::Mutex() noexcept = default;
Mutex::~Mutex() = default;
Mutex::Mutex(Mutex&&) noexcept = default;
Mutex& Mutex::operator=(Mutex&&) noexcept = default;
Status Mutex::initialize() noexcept { return ::initialize(impl_); }
Status Mutex::lock() noexcept {
    if (!impl_) return Status::closed;
    try {
        std::unique_lock lock(state.mutex);
        if (impl_->locked && impl_->owner == std::this_thread::get_id()) return Status::invalid_argument;
        if (impl_->locked) {
            Waiter waiter;
            state.changed.wait(lock, [&] { return !impl_->locked; });
        }
        impl_->locked = true;
        impl_->owner = std::this_thread::get_id();
        return Status::ok;
    } catch (...) { return Status::system_error; }
}
Status Mutex::try_lock() noexcept {
    if (!impl_) return Status::closed;
    try {
        std::unique_lock lock(state.mutex, std::try_to_lock);
        if (!lock.owns_lock() || impl_->locked) return Status::exhausted;
        impl_->locked = true;
        impl_->owner = std::this_thread::get_id();
        return Status::ok;
    } catch (...) { return Status::system_error; }
}
void Mutex::unlock() noexcept {
    std::lock_guard lock(state.mutex);
    if (impl_ && impl_->locked && impl_->owner == std::this_thread::get_id()) {
        impl_->locked = false;
        impl_->owner = {};
        state.changed.notify_all();
    }
}

Cancellation::Cancellation() noexcept = default;
Cancellation::~Cancellation() = default;
Cancellation::Cancellation(Cancellation&&) noexcept = default;
Cancellation& Cancellation::operator=(Cancellation&&) noexcept = default;
Status Cancellation::initialize() noexcept { return ::initialize(impl_); }
void Cancellation::request() noexcept {
    // Synchronize predicate update with wait registration: no lost wake window.
    std::lock_guard lock(state.mutex);
    if (impl_) impl_->requested.store(true);
    state.changed.notify_all();
}
bool Cancellation::requested() const noexcept {
    return impl_ && impl_->requested.load();
}

Event::Event() noexcept = default;
Event::~Event() = default;
Event::Event(Event&&) noexcept = default;
Event& Event::operator=(Event&&) noexcept = default;
Status Event::initialize() noexcept { return ::initialize(impl_); }
Status Event::signal() noexcept {
    if (!impl_) return Status::closed;
    std::lock_guard lock(state.mutex);
    impl_->pending = true;
    state.changed.notify_all();
    return Status::ok;
}
Status Event::wait(Deadline deadline, const Cancellation& cancel) noexcept {
    if (!impl_) return Status::closed;
    if (!cancel.impl_) return Status::invalid_argument;
    try {
        std::unique_lock lock(state.mutex);
        for (;;) {
            if (cancel.requested()) return Status::cancelled;
            if (impl_->pending) { impl_->pending = false; return Status::ok; }
            if (state.now >= deadline.nanoseconds) return Status::timed_out;
            Waiter waiter;
            state.changed.wait(lock);
        }
    } catch (...) { return Status::system_error; }
}

Udp::Udp() noexcept = default;
Udp::~Udp() { close(); }
Udp::Udp(Udp&& other) noexcept {
    std::lock_guard lock(state.mutex);
    impl_ = std::move(other.impl_);
    for (auto& slot : state.sockets) if (slot.owner == &other) slot.owner = this;
}
Udp& Udp::operator=(Udp&& other) noexcept {
    if (this != &other) {
        close();
        std::lock_guard lock(state.mutex);
        impl_ = std::move(other.impl_);
        for (auto& slot : state.sockets) if (slot.owner == &other) slot.owner = this;
    }
    return *this;
}
Status Udp::open(Endpoint peer) noexcept {
    if (impl_ || !valid_peer(peer)) return Status::invalid_argument;
    try {
        auto next = std::make_unique<Impl>(peer);
        std::lock_guard lock(state.mutex);
        const auto free = std::find_if(state.sockets.begin(), state.sockets.end(),
                                       [](const auto& slot) { return !slot.owner; });
        if (free == state.sockets.end()) return Status::exhausted;
        *free = {this, &next->script};
        impl_ = std::move(next);
        return Status::ok;
    }
    catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Status Udp::local_port(std::uint16_t& out) const noexcept {
    out = impl_ ? 49152 : 0; // Scripted port; no host resource.
    return impl_ ? Status::ok : Status::closed;
}
Status Udp::send(std::span<const std::byte> bytes) noexcept {
    if (!impl_) return Status::closed;
    if (bytes.empty() || bytes.size() > maximum_datagram) return Status::invalid_argument;
    try {
        std::lock_guard lock(state.mutex);
        if (state.outgoing.size() == 16) return Status::exhausted;
        state.outgoing.push_back({impl_->peer, {bytes.begin(), bytes.end()}});
        return Status::ok;
    } catch (const std::bad_alloc&) { return Status::exhausted; }
    catch (...) { return Status::system_error; }
}
Status Udp::receive(std::span<std::byte> buffer, std::size_t& count,
                    Deadline deadline, const Cancellation& cancel) noexcept {
    count = 0;
    if (!impl_) return Status::closed;
    if (buffer.empty() || !cancel.impl_) return Status::invalid_argument;
    try {
        std::unique_lock lock(state.mutex);
        for (;;) {
            if (cancel.requested()) return Status::cancelled;
            while (!impl_->script.incoming.empty()) {
                auto datagram = std::move(impl_->script.incoming.front());
                impl_->script.incoming.pop_front();
                if (!same_peer(datagram.peer, impl_->peer)) continue;
                if (datagram.bytes.empty() || datagram.bytes.size() > maximum_datagram)
                    return Status::invalid_datagram;
                count = datagram.bytes.size();
                if (count > buffer.size()) return Status::buffer_too_small;
                std::copy(datagram.bytes.begin(), datagram.bytes.end(), buffer.begin());
                return Status::ok;
            }
            if (state.now >= deadline.nanoseconds) return Status::timed_out;
            Waiter waiter;
            state.changed.wait(lock);
        }
    } catch (...) { count = 0; return Status::system_error; }
}
void Udp::close() noexcept {
    std::lock_guard lock(state.mutex);
    for (auto& slot : state.sockets) if (slot.owner == this) slot = {};
    impl_.reset(); // drops this lifetime's queued datagrams before any reopen
}
} // namespace wgc::platform

namespace wgc::test {
void reset() {
    std::lock_guard lock(state.mutex);
    if (state.resources || state.waiters) throw std::logic_error("reset with live owners/waiters");
    state.now = 0;
    state.wall = {1700000000, 0};
    state.fail_after = -1;
    for (const auto& slot : state.sockets)
        if (slot.owner) throw std::logic_error("reset with a registered socket");
    state.outgoing.clear();
}
void advance_to(std::uint64_t nanoseconds) {
    std::lock_guard lock(state.mutex);
    if (nanoseconds < state.now) throw std::logic_error("virtual monotonic clock cannot reverse");
    state.now = nanoseconds;
    state.changed.notify_all();
}
void set_wall_time(platform::WallTime value) {
    std::lock_guard lock(state.mutex);
    if (value.nanoseconds >= 1000000000) throw std::invalid_argument("wall nanoseconds");
    state.wall = value;
}
void fail_after(int successful_steps) {
    std::lock_guard lock(state.mutex);
    state.fail_after = successful_steps;
}
void inject(platform::Udp& socket, Endpoint source, std::span<const std::byte> datagram) {
    std::lock_guard lock(state.mutex);
    const auto target = std::find_if(state.sockets.begin(), state.sockets.end(),
                                     [&](const auto& slot) { return slot.owner == &socket; });
    if (target == state.sockets.end()) throw std::logic_error("inject into closed or moved socket");
    auto& incoming = target->script->incoming;
    if (incoming.size() == 16 || datagram.size() > platform::maximum_datagram + 1)
        throw std::length_error("script budget exceeded");
    incoming.push_back({source, {datagram.begin(), datagram.end()}});
    state.changed.notify_all();
}
std::vector<SentDatagram> sent() {
    std::lock_guard lock(state.mutex);
    return state.outgoing;
}
bool await_waiters(std::size_t count) {
    std::unique_lock lock(state.mutex);
    return state.observed.wait_for(lock, std::chrono::seconds(2), [&] { return state.waiters >= count; });
}
std::size_t waiters() { std::lock_guard lock(state.mutex); return state.waiters; }
std::size_t resources() { return state.resources; }
} // namespace wgc::test
