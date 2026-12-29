// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "faults.hpp"
#include "internal/runtime.hpp"
#include <tlhelp32.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <set>
#include <source_location>
#include <stdexcept>
#include <string>
#include <string_view>

using namespace wgc;
using namespace wgc::platform;
namespace {
// Test fixtures own only their event/snapshot handles here. Do not include the
// backend inline implementation: its fault-injected definitions belong solely
// to the separately compiled runtime/UDP library.
class Handle {
public:
    explicit Handle(HANDLE value = nullptr) noexcept : value_(value) {}
    ~Handle() { reset(); }
    Handle(Handle&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) { reset(); value_ = std::exchange(other.value_, nullptr); }
        return *this;
    }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const noexcept { return value_; }
private:
    void reset() noexcept { if (value_) (void)::CloseHandle(std::exchange(value_, nullptr)); }
    HANDLE value_;
};
void check(bool value, const std::source_location& loc = std::source_location::current()) {
    if (!value) throw std::runtime_error("UDP control assertion at line " + std::to_string(loc.line()));
}
void require(Status value, Status expected = Status::ok,
             const std::source_location& loc = std::source_location::current()) {
    if (value != expected) throw std::runtime_error("UDP control status at line " + std::to_string(loc.line()) +
        ": actual=" + std::to_string(static_cast<int>(value)) + " expected=" + std::to_string(static_cast<int>(expected)));
}
std::uint64_t now() {
    Clock clock; require(clock.initialize()); Deadline out; require(clock.now(out)); return out.nanoseconds;
}
Handle gate(bool manual = true) {
    Handle out(::CreateEventW(nullptr, manual ? TRUE : FALSE, FALSE, nullptr));
    check(out.get() != nullptr); return out;
}
void wait_gate(HANDLE handle) { check(::WaitForSingleObject(handle, 2000) == WAIT_OBJECT_0); }
struct Winsock {
    Winsock() { WSADATA data{}; check(::WSAStartup(MAKEWORD(2, 2), &data) == 0); }
    ~Winsock() { (void)::WSACleanup(); }
};
struct Peer {
    SOCKET socket{INVALID_SOCKET};
    Endpoint endpoint{};
    Peer() {
        socket = ::WSASocketW(AF_INET, SOCK_DGRAM, IPPROTO_UDP, nullptr, 0, WSA_FLAG_NO_HANDLE_INHERIT);
        check(socket != INVALID_SOCKET);
        try {
            sockaddr_in address{}; address.sin_family = AF_INET; address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            check(::bind(socket, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
            int length = sizeof(address); check(::getsockname(socket, reinterpret_cast<sockaddr*>(&address), &length) == 0);
            endpoint.port = ntohs(address.sin_port);
            endpoint.address.octets[0] = std::byte{127}; endpoint.address.octets[3] = std::byte{1};
        } catch (...) { (void)::closesocket(socket); throw; }
    }
    ~Peer() { (void)::closesocket(socket); }
    Peer(const Peer&) = delete;
    Peer& operator=(const Peer&) = delete;
    void send(std::uint16_t port, char value) const {
        sockaddr_in address{}; address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK); address.sin_port = htons(port);
        check(::sendto(socket, &value, 1, 0, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 1);
    }
    void expect(char value) const {
        fd_set read; FD_ZERO(&read); FD_SET(socket, &read); timeval duration{2, 0};
        check(::select(0, &read, nullptr, nullptr, &duration) == 1);
        char received{}; check(::recv(socket, &received, 1, 0) == 1 && received == value);
    }
};
struct Observe {
    Handle entered{gate(false)}, ready{gate()}, release{gate()};
    faults::Observation data;
    std::atomic<faults::Observation*>& slot;
    explicit Observe(bool receiver = false, bool held = false)
        : slot(receiver ? faults::receiving : faults::waiting) {
        data.entered = entered.get(); data.ready = ready.get(); data.release = release.get(); data.hold_return = held;
        check(slot.exchange(&data) == nullptr);
    }
    ~Observe() { unblock(); slot = nullptr; }
    void unblock() noexcept { (void)::SetEvent(release.get()); }
    void await_calls(unsigned count = 1) {
        const auto limit = ::GetTickCount64() + 2000;
        while (data.calls.load() < count) {
            const auto time = ::GetTickCount64(); check(time < limit);
            const auto result = ::WaitForSingleObject(entered.get(), static_cast<DWORD>(limit - time));
            check(result == WAIT_OBJECT_0 || data.calls.load() >= count);
        }
    }
    void settled() const { check(data.inflight == 0 && !data.gate_timeout); }
};
struct Session {
    Cancellation cancel;
    Udp udp;
    std::uint16_t port{};
    explicit Session(const Peer& peer) {
        require(cancel.initialize()); require(udp.open(peer.endpoint)); require(udp.local_port(port));
    }
};
struct Waiter {
    Session& session;
    Observe& observed;
    std::array<std::byte, 8> buffer{};
    std::span<std::byte> destination{buffer};
    std::size_t count{42};
    Status result{Status::system_error};
    std::uint64_t deadline{now() + 2000000000ULL};
    Handle done{gate()};
    Thread worker;
    bool* cleanup_settled{};
    Waiter(Session& owner, Observe& observation) : session(owner), observed(observation) { buffer.fill(std::byte{99}); }
    ~Waiter() {
        session.cancel.request(); observed.unblock(); const auto joined = worker.join();
        if (cleanup_settled) *cleanup_settled = joined == Status::ok && result == Status::cancelled &&
            count == 0 && observed.data.inflight == 0 && !observed.data.gate_timeout;
    }
    static void run(void* context) {
        auto& self = *static_cast<Waiter*>(context);
        self.result = self.session.udp.receive(self.destination, self.count, {self.deadline}, self.session.cancel);
        (void)::SetEvent(self.done.get());
    }
    void start() { require(worker.start(run, this)); }
    void join() { observed.unblock(); wait_gate(done.get()); require(worker.join()); observed.settled(); }
    void unchanged() const { check(count == 0); for (auto value : buffer) check(value == std::byte{99}); }
};
struct Resources { DWORD handles{}, threads{}; };
Resources resources() {
    Resources result;
    {
        const auto raw = ::CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0); check(raw != INVALID_HANDLE_VALUE);
        Handle snapshot(raw); THREADENTRY32 entry{}; entry.dwSize = sizeof(entry);
        check(::Thread32First(snapshot.get(), &entry) != 0);
        do { if (entry.th32OwnerProcessID == ::GetCurrentProcessId()) ++result.threads; }
        while (::Thread32Next(snapshot.get(), &entry));
        check(::GetLastError() == ERROR_NO_MORE_FILES);
    }
    check(::GetProcessHandleCount(::GetCurrentProcess(), &result.handles) != 0); return result;
}
void same(Resources before) {
    const auto after = resources(); check(before.handles == after.handles && before.threads == after.threads);
}
void warm() { Thread worker; require(worker.start([](void*) {}, nullptr)); require(worker.join()); }
void cancel_during() {
    Winsock application; Peer peer; Observe observed; Session session(peer); Waiter waiter(session, observed);
    waiter.start(); observed.await_calls(); const auto start = now(); session.cancel.request(); waiter.join();
    require(waiter.result, Status::cancelled); waiter.unchanged(); check(now() - start < 1000000000ULL);
    std::printf("CANCEL calls=%u elapsed_ns=%llu held=0 inflight=0\n", observed.data.calls.load(),
                static_cast<unsigned long long>(now() - start));
}
void control_clock_faults() {
    Winsock application; Peer peer; Session session(peer);
    std::array<std::byte, 8> buffer{}; buffer.fill(std::byte{99}); const auto before = buffer;
    std::size_t count{42}; const auto calls = faults::receives.load();
    // Compute the finite failure bound before injection. Only the linked UDP
    // receive may consume this failure, never a fixture deadline calculation.
    const Deadline deadline{now() + 100000000ULL}; faults::clock_error = true;
    require(session.udp.receive(buffer, count, deadline, session.cancel), Status::system_error);
    check(!faults::clock_error && faults::receives == calls + 1 && count == 0 && buffer == before);
    require(session.udp.receive(buffer, count, {}, session.cancel), Status::timed_out);
    check(count == 0 && buffer == before);
    peer.send(session.port, 42);
    require(session.udp.receive(buffer, count, {now() + 2000000000ULL}, session.cancel));
    check(count == 1 && buffer[0] == std::byte{42});
    std::puts("CLOCK injected_receive_failure=1 consumed=1 recovery_timeout=1 recovery_delivery=1 held=0 inflight=0");
}
struct Actor {
    HANDLE start;
    const Peer* peer;
    Session& session;
    Handle arrived{gate()};
    Thread worker;
    bool entered{}, released{};
    unsigned* cleanup_released{};
    Actor(HANDLE start_gate, const Peer* sender, Session& owner) : start(start_gate), peer(sender), session(owner) {}
    ~Actor() {
        (void)::SetEvent(start); const auto joined = worker.join();
        if (cleanup_released && joined == Status::ok && entered && released) ++*cleanup_released;
    }
    static void run(void* context) {
        auto& self = *static_cast<Actor*>(context); self.entered = true; (void)::SetEvent(self.arrived.get());
        if (::WaitForSingleObject(self.start, 2000) != WAIT_OBJECT_0) return;
        self.released = true;
        if (self.peer) self.peer->send(self.session.port, 42);
        else self.session.cancel.request();
    }
    void launch() { require(worker.start(run, this)); }
    void join() { require(worker.join()); check(entered && released); }
};
struct CleanupAudit { unsigned actors_released{}; bool waiter_settled{}; };
void race_round(const Peer& peer, bool inject, CleanupAudit* audit = nullptr) {
    Observe observed(false, true); Session session(peer); Waiter waiter(session, observed);
    waiter.start(); observed.await_calls(); Handle start = gate();
    Actor sender(start.get(), &peer, session), cancel(start.get(), nullptr, session);
    if (audit) {
        sender.cleanup_released = &audit->actors_released; cancel.cleanup_released = &audit->actors_released;
        waiter.cleanup_settled = &audit->waiter_settled;
    }
    sender.launch(); cancel.launch(); wait_gate(sender.arrived.get()); wait_gate(cancel.arrived.get());
    if (inject) throw std::runtime_error("controlled UDP cleanup");
    check(::SetEvent(start.get()) != 0); sender.join(); cancel.join(); wait_gate(observed.ready.get());
    const auto released = now(); waiter.join(); check(now() - released < 1000000000ULL);
    require(waiter.result, Status::cancelled); waiter.unchanged();
    Cancellation fresh; require(fresh.initialize());
    require(session.udp.receive(waiter.buffer, waiter.count, {}, fresh));
    check(waiter.count == 1 && waiter.buffer[0] == std::byte{42});
}
void readiness_race() {
    Winsock application; Peer peer; warm(); const auto before = resources();
    for (unsigned i = 0; i < 64; ++i) { race_round(peer, false); same(before); }
    std::printf("RACES rounds=64 handles=%lu threads=%lu held=0 inflight=0\n", before.handles, before.threads);
}
void race_cleanup() {
    Winsock application; Peer peer; warm(); const auto before = resources(); CleanupAudit audit; bool injected{};
    try { race_round(peer, true, &audit); }
    catch (const std::runtime_error& error) { injected = std::string_view(error.what()) == "controlled UDP cleanup"; }
    check(injected && audit.actors_released == 2 && audit.waiter_settled);
    check(faults::waiting == nullptr); same(before);
    std::puts("CLEANUP injected=1 actors_released=2 waiter_settled=1 held=0 inflight=0");
}
void cancel_after_receive() {
    Winsock application; Peer peer; Observe observed(true, true); Session session(peer); Waiter waiter(session, observed);
    peer.send(session.port, 42); waiter.start(); wait_gate(observed.ready.get());
    session.cancel.request(); waiter.join(); require(waiter.result, Status::cancelled); waiter.unchanged();
    Cancellation fresh; require(fresh.initialize());
    require(session.udp.receive(waiter.buffer, waiter.count, {}, fresh), Status::timed_out); check(waiter.count == 0);
    std::puts("STAGING received=1 cancelled_before_publication=1 caller_unchanged=1 held=0 inflight=0");
}
void deadline_readiness() {
    Winsock application; Peer peer; Observe observed(false, true); Session session(peer); Waiter waiter(session, observed);
    waiter.deadline = now() + 200000000ULL; waiter.start(); observed.await_calls();
    peer.send(session.port, 42); wait_gate(observed.ready.get());
    ::Sleep(250); check(now() >= waiter.deadline); waiter.join(); require(waiter.result);
    check(waiter.count == 1 && waiter.buffer[0] == std::byte{42});
    std::puts("DEADLINE readiness_after_expiry=1 held=0 inflight=0");
}
void spurious_wakes() {
    Winsock application; Peer peer; Observe observed; Session session(peer); Waiter waiter(session, observed);
    faults::spurious = 128; waiter.start(); observed.await_calls(129);
    check(faults::spurious == 0); const auto calls = observed.data.calls.load();
    ::Sleep(40); check(observed.data.calls == calls);
    session.cancel.request(); waiter.join(); require(waiter.result, Status::cancelled); waiter.unchanged();
    std::printf("SPURIOUS injected=128 idle_ms=40 calls=%u inflight=0\n", calls);
}
void buffer_lifetime() {
    Winsock application; Peer peer;
    struct Page {
        void* value{::VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE)};
        ~Page() { if (value) (void)::VirtualFree(value, 0, MEM_RELEASE); }
    } page;
    check(page.value != nullptr);
    Observe observed; Session session(peer); Waiter waiter(session, observed);
    auto* bytes = static_cast<std::byte*>(page.value);
    std::fill_n(bytes, 8, std::byte{99}); waiter.destination = {bytes, 8};
    waiter.start(); observed.await_calls(); session.cancel.request(); waiter.join(); require(waiter.result, Status::cancelled);
    check(waiter.count == 0); for (unsigned i = 0; i < 8; ++i) check(bytes[i] == std::byte{99});
    DWORD previous{}; check(::VirtualProtect(page.value, 4096, PAGE_NOACCESS, &previous) != 0);
    // The returned caller storage is now inaccessible while the former socket
    // receives another real packet, closes and immediately reopens.
    peer.send(session.port, 11); session.udp.close(); require(session.udp.open(peer.endpoint));
    require(session.udp.local_port(session.port)); Cancellation fresh; require(fresh.initialize());
    peer.send(session.port, 22); std::array<std::byte, 8> next{}; std::size_t count{};
    require(session.udp.receive(next, count, {now() + 2000000000ULL}, fresh)); check(count == 1 && next[0] == std::byte{22});
    std::puts("BUFFER returned_storage_noaccess=1 reopen_delivery=1 held=0 inflight=0");
}
void reuse_stress() {
    Winsock application; Peer peer, unrelated; warm();
    { Session warm_socket(peer); }
    const auto before = resources(); std::set<SOCKET> sockets; std::set<HANDLE> events;
    unsigned socket_reuses{}, event_reuses{}; std::uint64_t maximum{};
    for (unsigned i = 0; i < 500; ++i) {
        const auto start = now();
        {
            Observe observed(false, true); Session session(peer); Waiter waiter(session, observed);
            if (!sockets.insert(faults::last_socket.load()).second) ++socket_reuses;
            if (!events.insert(faults::last_event.load()).second) ++event_reuses;
            waiter.start(); observed.await_calls(); peer.send(session.port, 11); wait_gate(observed.ready.get());
            session.cancel.request(); waiter.join(); require(waiter.result, Status::cancelled); waiter.unchanged();
            // Close only after the admitted receiver joins. A real old frame is
            // queued when its handles are released and immediately reopened.
            session.udp.close(); session.udp.close(); require(session.udp.open(peer.endpoint));
            if (!sockets.insert(faults::last_socket.load()).second) ++socket_reuses;
            if (!events.insert(faults::last_event.load()).second) ++event_reuses;
            require(session.udp.local_port(session.port)); Cancellation fresh; require(fresh.initialize());
            peer.send(session.port, 22);
            require(session.udp.receive(waiter.buffer, waiter.count, {now() + 2000000000ULL}, fresh));
            check(waiter.count == 1 && waiter.buffer[0] == std::byte{22});
            require(session.udp.receive(waiter.buffer, waiter.count, {}, fresh), Status::timed_out); check(waiter.count == 0);
        }
        unrelated.send(peer.endpoint.port, 33); peer.expect(33); same(before);
        const auto elapsed = now() - start; check(elapsed < 1000000000ULL); if (elapsed > maximum) maximum = elapsed;
        check(faults::startups == faults::cleanups && faults::sockets == faults::closes);
    }
    check(socket_reuses != 0 && event_reuses != 0);
    std::printf("REUSE cycles=500 socket_reuses=%u event_reuses=%u handles=%lu threads=%lu max_ns=%llu held=0 inflight=0\n",
                socket_reuses, event_reuses, before.handles, before.threads, static_cast<unsigned long long>(maximum));
}
}
int main(int argc, char** argv) {
    if (argc != 2) return 2;
    try {
        const std::string_view name(argv[1]);
        if (name == "cancel_during") cancel_during();
        else if (name == "control_clock_faults") control_clock_faults();
        else if (name == "readiness_race") readiness_race();
        else if (name == "race_cleanup") race_cleanup();
        else if (name == "cancel_after_receive") cancel_after_receive();
        else if (name == "deadline_readiness") deadline_readiness();
        else if (name == "spurious_wakes") spurious_wakes();
        else if (name == "buffer_lifetime") buffer_lifetime();
        else if (name == "reuse_stress") reuse_stress();
        else return 2;
        std::printf("PASS %s\n", argv[1]); return 0;
    } catch (const std::exception& error) { std::fprintf(stderr, "FAIL %s: %s\n", argv[1], error.what()); return 1; }
}
