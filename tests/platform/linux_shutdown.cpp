// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "contract_cases.hpp"
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <csignal>
#include <cstring>
#include <dirent.h>
#include <fcntl.h>
#include <iostream>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace {
using namespace wgc;
using namespace wgc::platform;
using namespace wgc::test;
using namespace std::chrono_literals;
Deadline later(std::uint64_t interval = 2000000000ULL) {
    Clock clock; Deadline result;
    expect(clock.initialize(), Status::ok, "clock initialization");
    expect(clock.now(result), Status::ok, "clock read");
    result.nanoseconds += interval;
    return result;
}
struct Observer {
    std::mutex mutex;
    std::condition_variable changed;
    bool entered{}, hold{}, release{}, actors_go{};
    unsigned actors_ready{}, actors_done{};
    bool wait(bool Observer::* predicate) {
        std::unique_lock lock(mutex);
        return changed.wait_for(lock, 2s, [&] { return this->*predicate; });
    }
    void release_all() {
        std::lock_guard lock(mutex);
        release = true; actors_go = true; changed.notify_all();
    }
};
std::atomic<Observer*> observed{};
struct Observation {
    Observer state;
    Observation() { observed.store(&state); }
    ~Observation() { observed.store(nullptr); }
};

struct Waiting {
    Clock clock;
    Mutex mutex;
    Cancellation cancel;
    Event event;
    Status& result;
    Thread worker; // Destroyed/joined before the objects the worker uses.
    explicit Waiting(Status& output) : result(output) {
        expect(clock.initialize(), Status::ok, "clock");
        expect(mutex.initialize(), Status::ok, "mutex");
        expect(cancel.initialize(), Status::ok, "cancel");
        expect(event.initialize(), Status::ok, "event");
    }
    ~Waiting() { cancel.request(); } // Thread's joining destructor follows.
    void start() {
        expect(worker.start([](void* context) {
            auto& self = *static_cast<Waiting*>(context);
            self.result = self.event.wait(later(), self.cancel);
        }, this), Status::ok, "worker start");
    }
};

std::size_t entries(const char* path) {
    DIR* directory = ::opendir(path);
    require(directory != nullptr, "open Linux resource inventory");
    struct Close { DIR* value; ~Close() { (void)::closedir(value); } } close{directory};
    std::size_t count = 0;
    errno = 0;
    while (const auto* entry = ::readdir(directory)) {
        if (std::strcmp(entry->d_name, ".") && std::strcmp(entry->d_name, "..")) ++count;
    }
    require(errno == 0, "read resource inventory");
    return count;
}
struct Resources {
    std::size_t descriptors{entries("/proc/self/fd")};
    std::size_t threads{entries("/proc/self/task")};
    void check() const {
        const auto deadline = std::chrono::steady_clock::now() + 2s;
        // pthread_join can finish while the kernel completes final task removal.
        for (;;) {
            if (entries("/proc/self/fd") == descriptors && entries("/proc/self/task") == threads) return;
            require(std::chrono::steady_clock::now() < deadline, "resources return to exact baseline");
            std::this_thread::yield();
        }
    }
};

volatile std::sig_atomic_t delivered{};
extern "C" void application_handler(int) { delivered = 1; }
struct ApplicationSignals {
    struct sigaction previous{};
    std::array<struct sigaction, NSIG> snapshot{};
    std::array<bool, NSIG> valid{};
    ApplicationSignals() {
        struct sigaction action{};
        action.sa_handler = application_handler;
        require(::sigemptyset(&action.sa_mask) == 0, "signal mask");
        require(::sigaction(SIGUSR1, &action, &previous) == 0, "install application handler");
        try {
            for (int signal = 1; signal < NSIG; ++signal)
                valid[signal] = ::sigaction(signal, nullptr, &snapshot[signal]) == 0;
            require(::raise(SIGUSR1) == 0 && delivered == 1, "application handler before runtime");
        } catch (...) {
            (void)::sigaction(SIGUSR1, &previous, nullptr);
            throw;
        }
    }
    ~ApplicationSignals() { (void)::sigaction(SIGUSR1, &previous, nullptr); }
    void check() const {
        for (int signal = 1; signal < NSIG; ++signal) {
            if (!valid[signal]) continue; // glibc reserves internal signal numbers.
            struct sigaction current{};
            require(::sigaction(signal, nullptr, &current) == 0, "query application disposition");
            require(current.sa_handler == snapshot[signal].sa_handler &&
                    current.sa_flags == snapshot[signal].sa_flags, "signal handler/flags preserved");
            for (int member = 1; member < NSIG; ++member)
                require(::sigismember(&current.sa_mask, member) == ::sigismember(&snapshot[signal].sa_mask, member),
                        "signal handler mask preserved");
        }
        delivered = 0;
        require(::raise(SIGUSR1) == 0 && delivered == 1, "application handler remains callable");
    }
};
class ApplicationSocket {
public:
    ApplicationSocket() {
        descriptor_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        require(descriptor_ >= 0, "application UDP socket");
        peer_.sin_family = AF_INET;
        peer_.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (::bind(descriptor_, reinterpret_cast<const sockaddr*>(&peer_), sizeof(peer_)) != 0) {
            (void)::close(descriptor_); descriptor_ = -1; require(false, "application loopback bind");
        }
        socklen_t length = sizeof(peer_);
        if (::getsockname(descriptor_, reinterpret_cast<sockaddr*>(&peer_), &length) != 0) {
            (void)::close(descriptor_); descriptor_ = -1; require(false, "application loopback endpoint");
        }
    }
    ~ApplicationSocket() { if (descriptor_ >= 0) (void)::close(descriptor_); }
    ApplicationSocket(const ApplicationSocket&) = delete;
    ApplicationSocket& operator=(const ApplicationSocket&) = delete;
    void exchange(std::uint64_t sequence) const {
        require(::sendto(descriptor_, &sequence, sizeof(sequence), 0,
                         reinterpret_cast<const sockaddr*>(&peer_), sizeof(peer_)) == sizeof(sequence), "application send after cleanup");
        pollfd ready{descriptor_, POLLIN, 0};
        int result;
        const auto end = std::chrono::steady_clock::now() + 2s;
        do {
            const auto remaining = end - std::chrono::steady_clock::now();
            require(remaining > 0ns, "application receive finite deadline");
            const auto rounded = std::chrono::ceil<std::chrono::milliseconds>(remaining).count();
            result = ::poll(&ready, 1, static_cast<int>(rounded));
        } while (result < 0 && errno == EINTR);
        require(result == 1 && (ready.revents & POLLIN), "application receive readiness");
        std::uint64_t received{};
        require(::recv(descriptor_, &received, sizeof(received), MSG_TRUNC) == sizeof(received) && received == sequence,
                "independent application socket remains usable");
    }
private:
    int descriptor_{-1};
    sockaddr_in peer_{};
};

void race() {
    ApplicationSocket socket;
    ApplicationSignals signals;
    const Resources baseline;
    struct ExpectedCleanup {};
    for (unsigned iteration = 0; iteration < 65; ++iteration) {
        Observation observation;
        observation.state.hold = true;
        Status result{Status::system_error};
        bool cleanup_exercised = false;
        try {
            Waiting waiting(result);
            struct Actor { Waiting* waiting; Observer* state; bool cancel; } contexts[2]{
                {&waiting, &observation.state, false}, {&waiting, &observation.state, true}};
            Thread actors[2];
            struct Release {
                Waiting& waiting; Observer& state;
                ~Release() { waiting.cancel.request(); state.release_all(); }
            } cleanup{waiting, observation.state};
            waiting.start();
            require(observation.state.wait(&Observer::entered), "waiter entered native poll before actors");
            for (unsigned i = 0; i < 2; ++i) expect(actors[i].start([](void* data) {
                auto& actor = *static_cast<Actor*>(data);
                {
                    std::unique_lock lock(actor.state->mutex);
                    ++actor.state->actors_ready; actor.state->changed.notify_all();
                    require(actor.state->changed.wait_for(lock, 2s, [&] { return actor.state->actors_go; }), "actor release timeout");
                }
                if (actor.cancel) actor.waiting->cancel.request();
                else expect(actor.waiting->event.signal(), Status::ok, "racing event signal");
                std::lock_guard lock(actor.state->mutex);
                ++actor.state->actors_done; actor.state->changed.notify_all();
            }, &contexts[i]), Status::ok, "race actor start");
            {
                std::unique_lock lock(observation.state.mutex);
                require(observation.state.changed.wait_for(lock, 2s, [&] { return observation.state.actors_ready == 2; }),
                        "both concurrent actors held before release");
                if (iteration == 64) throw ExpectedCleanup{};
                observation.state.actors_go = true; observation.state.changed.notify_all();
                require(observation.state.changed.wait_for(lock, 2s, [&] { return observation.state.actors_done == 2; }),
                        "both concurrent requests complete before poll release");
            }
            observation.state.release_all();
            for (auto& actor : actors) expect(actor.join(), Status::ok, "race actor settled");
            expect(waiting.worker.join(), Status::ok, "race waiter settled");
            expect(result, Status::cancelled, "cancellation wins simultaneous notification");
            Cancellation fresh;
            expect(fresh.initialize(), Status::ok, "fresh cancellation");
            expect(waiting.event.wait({}, fresh), Status::ok, "cancelled wait preserves pending signal");
            expect(waiting.event.wait({}, fresh), Status::timed_out, "signal consumed exactly once");
        } catch (const ExpectedCleanup&) {
            cleanup_exercised = true;
        }
        require(cleanup_exercised == (iteration == 64), "expected failure cleanup path executed");
        expect(result, Status::cancelled, "wait settled after scope cleanup");
        require(observation.state.release && observation.state.actors_done == 2, "no held or running actors after cleanup");
        baseline.check(); socket.exchange(iteration);
    }
    signals.check(); baseline.check();
    std::cout << "race rounds=64; injected cleanup probes=1; actors settled=130; waits settled=65; held gates=0; baseline/final descriptors="
              << baseline.descriptors << "; threads=" << baseline.threads << '\n';
}
void deadline() {
    Cancellation cancel; Event event;
    expect(cancel.initialize(), Status::ok, "cancel"); expect(event.initialize(), Status::ok, "event");
    for (unsigned iteration = 0; iteration < 8; ++iteration) {
        const auto end = later(5000000);
        expect(event.wait(end, cancel), Status::timed_out, "native deadline expiry");
        const auto now = later(0);
        require(now.nanoseconds >= end.nanoseconds, "deadline never expires early");
    }
    std::cout << "deadlines expired=8; early returns=0; waits settled=8\n";
}
void cycles() {
    ApplicationSocket socket;
    ApplicationSignals signals;
    const Resources baseline;
    socket.exchange(0);
    for (unsigned iteration = 1; iteration <= 1000; ++iteration) {
        Status result{Status::system_error};
        Observation observation;
        {
            Waiting waiting(result);
            waiting.start();
            require(observation.state.wait(&Observer::entered), "cycle reached blocked native wait");
            // Waiting requests cancellation, then Thread's destructor joins
            // before event, cancellation, mutex and clock owners are destroyed.
        }
        expect(result, Status::cancelled, "joining destructor follows cancellation");
        baseline.check(); socket.exchange(iteration);
    }
    signals.check(); baseline.check();
    std::cout << "creation/teardown cycles=1000; waits settled=1000; held gates=0; application exchanges=1001; baseline/final descriptors="
              << baseline.descriptors << "; threads=" << baseline.threads << "; application handlers preserved\n";
}
}
extern "C" int __real_poll(pollfd*, nfds_t, int);
extern "C" int __wrap_poll(pollfd* descriptors, nfds_t count, int timeout) {
    auto* observation = observed.load();
    if (observation && count == 2) {
        std::lock_guard lock(observation->mutex);
        observation->entered = true; observation->changed.notify_all();
    }
    const int result = __real_poll(descriptors, count, timeout);
    if (observation && count == 2 && observation->hold && !observation->wait(&Observer::release)) {
        errno = ETIMEDOUT; return -1;
    }
    return result;
}
int main(int argc, char** argv) {
    try {
        require(argc == 2, "one shutdown case required");
        const std::string_view name(argv[1]);
        if (name == "race") race();
        else if (name == "deadline") deadline();
        else if (name == "cycles") cycles();
        else require(false, "known shutdown case");
        std::cout << "PASS " << name << '\n';
        return 0;
    } catch (const std::exception& error) { std::cerr << error.what() << '\n'; return 1; }
}
