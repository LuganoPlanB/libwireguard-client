// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/owner.hpp"
#include "internal/runtime.hpp"
#include "internal/lwip_clock.hpp"
#include "packets.hpp"
#include "stream.hpp"
#include "datagram.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/init.h"
#include "lwip/ip.h"
#include "lwip/ip4.h"
#include "lwip/ip6.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"
#include <sodium.h>
}
#include <algorithm>
#include <array>
#include <atomic>
#include <cstring>
#include <new>
#include <utility>

namespace wgc {
namespace {
std::atomic_flag stack_slot = ATOMIC_FLAG_INIT;
bool stack_initialized{}; // protected by the sole-owner slot across lifetimes
thread_local void* stack_thread{};
constexpr auto infinity = std::numeric_limits<std::uint64_t>::max();
Deadline after(Deadline now, std::uint64_t duration) noexcept {
    return {duration > infinity - now.nanoseconds ? infinity : now.nanoseconds + duration};
}
Status map(err_t result) noexcept {
    return result == ERR_OK ? Status::ok : result == ERR_MEM || result == ERR_BUF ? Status::exhausted :
        result == ERR_RTE ? Status::denied : Status::system_error;
}
}
struct Owner::Impl {
    struct Job { OwnerCommand command; std::uint64_t sequence{}; bool occupied{}; };
    struct Timer { Impl* owner{}; std::uint64_t token{}; bool active{}; };
    ConfigView config;
    OwnerCallbacks callbacks;
    platform::Mutex mutex;
    platform::Event wake, started;
    platform::Cancellation stop_signal;
    platform::Clock clock;
    PacketPolicy policy;
    Packets packets;
    Streams streams;
    Datagrams datagrams;
    std::array<Job, 256> jobs;
    std::array<Timer, 16> timers{};
    std::size_t job_count{}, job_bytes{};
    std::uint64_t next_sequence{1};
    netif interface{};
    bool clock_active{}, netif_active{}, claimed{};
    std::atomic<bool> stopping{}, running{};
    std::atomic<Status> result{Status::ok}, startup{Status::system_error};
    std::atomic<std::uint64_t> loops{}, timer_checks{}, waits{}, wakes{}, commands{}, expired{},
        input{}, input_drops{}, rx_contentions{}, queued{}, bytes{}, peak_queued{}, peak_bytes{};
    platform::Thread thread; // waits/resources above outlive join
    Impl(const ConfigView& value, OwnerCallbacks hooks) : config(value), callbacks(hooks), policy(value) {}
    static void signal(void* context) noexcept {
        auto& self = *static_cast<Impl*>(context);
        const auto status = self.wake.signal();
        if (status != Status::ok) self.fail(status);
    }
    void fail(Status cause) noexcept {
        auto expected = Status::ok;
        (void)result.compare_exchange_strong(expected, cause);
        stopping.store(true); stop_signal.request();
    }
    void dispatch(std::uint64_t token, Status status, std::span<const std::byte> data = {}) {
        if (callbacks.command) callbacks.command(callbacks.context, token, status, data);
    }
    static err_t initialize_netif(netif* device) noexcept {
        auto& self = *static_cast<Impl*>(device->state);
        device->name[0] = 'w'; device->name[1] = 'g';
        device->mtu = static_cast<u16_t>(self.config.mtu);
        device->output = output;
        device->output_ip6 = output6;
        device->flags = 0; // raw point-to-point IP: no Ethernet, ARP or broadcast
        return ERR_OK;
    }
    static err_t output(netif* device, pbuf* chain, const ip4_addr_t*) noexcept {
        auto& self = *static_cast<Impl*>(device->state);
        if (stack_thread != &self || !chain || chain->tot_len > self.config.mtu) return ERR_IF;
        try {
            std::array<std::byte, 1420> bytes;
            if (pbuf_copy_partial(chain, bytes.data(), chain->tot_len, 0) != chain->tot_len) return ERR_BUF;
            const std::span<const std::byte> view{bytes.data(), chain->tot_len};
            PacketPolicy::Transmission admission;
            if (self.policy.prepare_transmit(view, admission) != Status::ok) return ERR_RTE;
            Packet packet;
            if (Packet::copy(view, self.config.mtu, packet) != Status::ok) return ERR_MEM;
            // Every stack output, including timers/errors/cleanup, enters this
            // composition-owned gate. No direct engine or packet-ring entry.
            const auto sent = self.callbacks.transmit(self.callbacks.context, std::move(packet));
            if (sent == Status::ok && self.policy.commit_transmit(admission) != Status::ok) {
                self.fail(Status::system_error); return ERR_IF;
            }
            return sent == Status::ok ? err_t{ERR_OK} : sent == Status::exhausted ? err_t{ERR_MEM} : err_t{ERR_IF};
        } catch (const std::bad_alloc&) { self.fail(Status::exhausted); return ERR_MEM; }
        catch (...) { self.fail(Status::system_error); return ERR_IF; }
    }
    static err_t output6(netif* device, pbuf* chain, const ip6_addr_t*) noexcept {
        // Raw IP needs neither neighbor resolution nor a link-layer address.
        return output(device, chain, nullptr);
    }
    static void timer(void* context) noexcept {
        auto& value = *static_cast<Timer*>(context);
        value.active = false;
        if (value.owner->stopping.load()) return;
        try { value.owner->dispatch(value.token, Status::ok); }
        catch (const std::bad_alloc&) { value.owner->fail(Status::exhausted); }
        catch (...) { value.owner->fail(Status::system_error); }
    }
    bool now(Deadline& value) noexcept {
        const auto status = clock.now(value);
        if (status == Status::ok) return true;
        fail(status); return false;
    }
    bool clock_ok() noexcept {
        const auto status = lwip_clock_status();
        if (status == Status::ok) return true;
        fail(status); return false;
    }
    // At most sixteen commands per turn, then input and lwIP timers get a turn.
    Deadline drain_commands(bool& more) {
        Deadline earliest{infinity}; more = false;
        for (unsigned batch = 0; batch <= 16; ++batch) {
            if (stopping.load()) return earliest;
            Deadline time;
            if (!now(time)) return earliest;
            OwnerCommand command;
            bool found = false;
            {
                platform::Lock lock;
                const auto status = platform::Lock::try_acquire(mutex, lock);
                // Every producer signals after releasing this mutex, including
                // rejected full-queue posts; no unrelated holder exists.
                if (status == Status::exhausted) return {infinity};
                if (status != Status::ok) { fail(status); return earliest; }
                earliest = {infinity};
                Job* selected{};
                for (auto& job : jobs) {
                    if (!job.occupied) continue;
                    const auto due = std::min(job.command.ready.nanoseconds, job.command.deadline.nanoseconds);
                    earliest.nanoseconds = std::min(earliest.nanoseconds, due);
                    if (due <= time.nanoseconds && (!selected || job.sequence < selected->sequence)) selected = &job;
                }
                if (selected) {
                    if (batch == 16) { more = true; return earliest; }
                    job_bytes -= selected->command.payload.bytes().size(); --job_count;
                    command = std::move(selected->command); selected->occupied = false;
                    queued.store(job_count); bytes.store(job_bytes); found = true;
                }
            }
            if (!found) return earliest;
            const bool late = time.nanoseconds >= command.deadline.nanoseconds;
            ++commands; if (late) ++expired;
            dispatch(command.token, late ? Status::timed_out : Status::ok,
                     late ? std::span<const std::byte>{} : command.payload.bytes());
        }
        return earliest;
    }
    bool drain_input() {
        for (unsigned batch = 0; batch < 16; ++batch) {
            if (stopping.load()) return false;
            std::array<std::byte, 1420> data;
            std::size_t size{};
            const auto status = packets.receive(data, size);
            if (status == Status::contended) { ++rx_contentions; return false; }
            if (status == Status::exhausted || status == Status::closed) return false;
            if (status != Status::ok) { ++input_drops; continue; }
            // RX must remain possible when queued TCP sends fill MEM_SIZE.
            // Its independent fixed pool reserves space for ACKs/progress;
            // outgoing packets continue to use the ordinary PBUF_RAM heap.
            auto* packet = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(size), PBUF_POOL);
            if (!packet) { ++input_drops; continue; }
            if (pbuf_take(packet, data.data(), static_cast<u16_t>(size)) != ERR_OK) {
                pbuf_free(packet); ++input_drops; continue;
            }
            const auto accepted = interface.input(packet, &interface);
            // ERR_OK transfers ownership even if the stack drops the packet.
            // On an input error the caller retains it and frees on this owner.
            if (accepted != ERR_OK) { pbuf_free(packet); ++input_drops; }
            else ++input;
        }
        return true;
    }
    void work() {
        auto initialized = clock.initialize();
        if (initialized != Status::ok) { fail(initialized); return; }
        initialized = lwip_clock_initialize();
        if (initialized != Status::ok) { fail(initialized); return; }
        clock_active = true;
        if (sodium_init() < 0) { fail(Status::system_error); return; }
        if (!stack_initialized) { lwip_init(); stack_initialized = true; }
        else sys_restart_timeouts();
        if (!clock_ok()) return;
        ip4_addr_t address{}, mask{}, gateway{};
        for (const auto& local : config.local_addresses)
            if (local.family == AddressFamily::ipv4) std::memcpy(&address.addr, local.octets.data(), 4);
        mask.addr = 0xffffffffU;
        if (!netif_add(&interface, &address, &mask, &gateway, this, initialize_netif, ip_input)) {
            fail(Status::exhausted); return;
        }
        netif_active = true;
        for (const auto& local : config.local_addresses) {
            if (local.family != AddressFamily::ipv6) continue;
            ip6_addr_t assigned{};
            std::memcpy(assigned.addr, local.octets.data(), 16);
            netif_ip6_addr_set(&interface, 0, &assigned);
            netif_ip6_addr_set_state(&interface, 0, IP6_ADDR_PREFERRED);
        }
        netif_set_default(&interface); netif_set_up(&interface); netif_set_link_up(&interface);
        startup.store(Status::ok); running.store(true);
        if (started.signal() != Status::ok) { fail(Status::system_error); return; }
        while (!stopping.load()) {
            ++loops; ++timer_checks; sys_check_timeouts();
            if (!clock_ok()) break;
            bool commands_ready{};
            auto deadline = drain_commands(commands_ready);
            const bool input_ready = drain_input();
            Deadline stream_time;
            if (!now(stream_time)) break;
            deadline.nanoseconds = std::min(deadline.nanoseconds, streams.drive(stream_time).nanoseconds);
            deadline.nanoseconds = std::min(deadline.nanoseconds, datagrams.drive(stream_time).nanoseconds);
            if (packets.status() != Status::ok) fail(packets.status());
            if (stopping.load() || !clock_ok()) break;
            ++timer_checks; sys_check_timeouts();
            Deadline time;
            if (!now(time)) break;
            const auto sleep = sys_timeouts_sleeptime();
            if (!clock_ok()) break;
            if (commands_ready || input_ready) continue;
            if (sleep != SYS_TIMEOUTS_SLEEPTIME_INFINITE)
                deadline.nanoseconds = std::min(deadline.nanoseconds, after(time, std::uint64_t{sleep} * 1000000).nanoseconds);
            ++waits;
            const auto waited = wake.wait(deadline, stop_signal);
            if (waited == Status::ok) ++wakes;
            else if (waited != Status::timed_out && waited != Status::cancelled) fail(waited);
        }
    }
    void cleanup() noexcept {
        streams.stop(result.load() == Status::ok ? Status::cancelled : result.load());
        datagrams.stop(result.load() == Status::ok ? Status::cancelled : result.load());
        for (std::size_t remaining = 0; remaining < jobs.size(); ++remaining) {
            OwnerCommand command;
            {
                platform::Lock lock;
                if (platform::Lock::acquire(mutex, lock) != Status::ok) { fail(Status::system_error); break; }
                Job* selected{};
                for (auto& job : jobs) if (job.occupied && (!selected || job.sequence < selected->sequence)) selected = &job;
                if (!selected) break;
                job_bytes -= selected->command.payload.bytes().size(); --job_count;
                command = std::move(selected->command); selected->occupied = false;
                queued.store(job_count); bytes.store(job_bytes);
            }
            try { dispatch(command.token, Status::cancelled); }
            catch (...) { fail(Status::system_error); }
        }
        queued.store(0); bytes.store(0);
        if (clock_active) {
            for (auto& value : timers) if (value.active) {
                sys_untimeout(timer, &value); value.active = false;
            }
            if (netif_active) {
                // Every PCB and callback belongs to this generation. Abort on
                // owner before removing its netif; cleanup output hits the
                // closed tunnel gate. Datagrams detached their PCBs above.
                while (tcp_active_pcbs) tcp_abort(tcp_active_pcbs);
                while (tcp_tw_pcbs) tcp_abort(tcp_tw_pcbs);
                while (tcp_bound_pcbs) tcp_abort(tcp_bound_pcbs);
                while (tcp_listen_pcbs.listen_pcbs)
                    (void)tcp_close(reinterpret_cast<tcp_pcb*>(tcp_listen_pcbs.listen_pcbs));
                netif_set_down(&interface); netif_set_link_down(&interface); netif_remove(&interface);
                netif_active = false;
            }
            lwip_clock_stop(); clock_active = false;
        }
        packets.cancel(); running.store(false); stopping.store(true);
    }
    static void entry(void* context) noexcept {
        auto& self = *static_cast<Impl*>(context);
        stack_thread = &self;
        try { self.work(); }
        catch (const std::bad_alloc&) { self.fail(Status::exhausted); }
        catch (...) { self.fail(Status::system_error); }
        self.cleanup();
        (void)self.started.signal();
        stack_thread = nullptr;
    }
};
Owner::Owner() noexcept = default;
Owner::~Owner() { stop(); }
Owner::Owner(Owner&& other) noexcept = default;
Owner& Owner::operator=(Owner&& other) noexcept {
    if (this != &other) { stop(); impl_ = std::move(other.impl_); }
    return *this;
}
Status Owner::start(const ConfigView& config, OwnerCallbacks callbacks) noexcept {
    if (impl_ && impl_->running.load()) return Status::invalid_argument;
    if (!callbacks.transmit || config.local_addresses.empty() || config.local_addresses.size() > 2)
        return Status::invalid_argument;
    if (stack_slot.test_and_set()) return Status::exhausted;
    bool claimed = true;
    try {
        stop(); impl_.reset();
        auto candidate = std::make_unique<Impl>(config, callbacks);
        candidate->claimed = true; claimed = false; impl_ = std::move(candidate);
        for (auto status : {impl_->mutex.initialize(), impl_->wake.initialize(), impl_->started.initialize(), impl_->stop_signal.initialize()})
            if (status != Status::ok) { stop(); impl_.reset(); return status; }
        auto status = impl_->packets.initialize(config, impl_->policy, {Impl::signal, impl_.get()});
        if (status != Status::ok) { stop(); impl_.reset(); return status; }
        status = impl_->streams.initialize(config, impl_->policy, Impl::signal, impl_.get());
        if (status != Status::ok) { stop(); impl_.reset(); return status; }
        status = impl_->datagrams.initialize(config, impl_->policy, Impl::signal, impl_.get());
        if (status != Status::ok) { stop(); impl_.reset(); return status; }
        status = impl_->thread.start(Impl::entry, impl_.get());
        if (status != Status::ok) { stop(); impl_.reset(); return status; }
        status = impl_->started.wait({infinity}, impl_->stop_signal);
        if (status == Status::ok) status = impl_->startup.load();
        else if (impl_->result.load() != Status::ok) status = impl_->result.load();
        if (status != Status::ok) { stop(); impl_.reset(); }
        return status;
    } catch (const std::bad_alloc&) { if (claimed) stack_slot.clear(); stop(); return Status::exhausted; }
    catch (...) { if (claimed) stack_slot.clear(); stop(); return Status::system_error; }
}
void Owner::stop() noexcept {
    if (!impl_) return;
    if (stack_thread == impl_.get()) { impl_->fail(Status::invalid_argument); return; }
    impl_->stopping.store(true); impl_->stop_signal.request();
    (void)impl_->wake.signal();
    const auto joined = impl_->thread.join();
    if (joined != Status::ok) { impl_->fail(joined); return; }
    if (impl_->packets.vendor_ops()) {
        const auto packet_status = impl_->packets.status();
        if (packet_status != Status::ok) impl_->fail(packet_status);
    }
    if (impl_->claimed) { stack_slot.clear(); impl_->claimed = false; }
}
Status Owner::post(OwnerCommand command) noexcept {
    if (!impl_ || impl_->stopping.load()) return Status::closed;
    if (command.token == 0 || !impl_->callbacks.command) return Status::invalid_argument;
    Status result = Status::exhausted;
    {
        platform::Lock lock;
        const auto status = platform::Lock::acquire(impl_->mutex, lock);
        if (status != Status::ok) return status;
        if (impl_->stopping.load()) return Status::closed;
        const auto size = command.payload.bytes().size();
        if (impl_->next_sequence != infinity && impl_->job_count < impl_->config.queue_packet_limit && size <= impl_->config.queue_byte_limit - impl_->job_bytes) {
            for (auto& job : impl_->jobs) if (!job.occupied) {
                impl_->job_bytes += size; ++impl_->job_count;
                job.command = std::move(command); job.occupied = true;
                job.sequence = impl_->next_sequence++;
                impl_->queued.store(impl_->job_count); impl_->bytes.store(impl_->job_bytes);
                impl_->peak_queued.store(std::max(impl_->peak_queued.load(), std::uint64_t{impl_->job_count}));
                impl_->peak_bytes.store(std::max(impl_->peak_bytes.load(), std::uint64_t{impl_->job_bytes}));
                result = Status::ok; break;
            }
        }
    }
    const auto signaled = impl_->wake.signal();
    if (signaled != Status::ok) { impl_->fail(signaled); return signaled; }
    return result;
}
Status Owner::receive(Packet packet) noexcept {
    if (!impl_ || impl_->stopping.load()) return Status::closed;
    return impl_->packets.ingress(std::move(packet));
}
Status Owner::dial_stream(Endpoint destination, Deadline deadline, std::shared_ptr<Stream>& out, const std::atomic<Status>& interrupted) noexcept {
    out.reset();
    if (!impl_ || impl_->stopping.load()) return Status::closed;
    return impl_->streams.dial(destination, deadline, out, interrupted);
}
void Owner::cancel_streams() noexcept {
    if (impl_) { impl_->streams.cancel(); impl_->datagrams.cancel(); }
}
Status Owner::open_datagram(Endpoint destination, std::shared_ptr<Datagram>& out, const std::atomic<Status>& interrupted,
                            bool wait_for_slot) noexcept {
    out.reset();
    if (!impl_ || impl_->stopping.load()) return Status::closed;
    return impl_->datagrams.open(destination, out, interrupted, wait_for_slot);
}
DatagramQueueStats Owner::datagram_stats() const noexcept { return impl_ ? impl_->datagrams.stats() : DatagramQueueStats{}; }
Status Owner::queue_transmit(Packet packet) noexcept {
    if (!impl_ || stack_thread != impl_.get()) return Status::denied;
    return impl_->packets.transmit(std::move(packet));
}
const void* Owner::packet_ops() const noexcept { return impl_ ? impl_->packets.vendor_ops() : nullptr; }
std::size_t Owner::packet_occupancy(bool transmit) const noexcept {
    return impl_ ? impl_->packets.stats(transmit).packets : 0;
}
Status Owner::permit(FlowKind kind, Endpoint local, Endpoint remote, FlowId& out) noexcept {
    out = {};
    if (!impl_ || stack_thread != impl_.get()) return Status::denied;
    return impl_->policy.permit_flow(kind == FlowKind::stream ? InnerProtocol::tcp : InnerProtocol::udp, local, remote, out);
}
Status Owner::send_ip(Packet packet) noexcept {
    if (!impl_ || stack_thread != impl_.get()) return Status::denied;
    if (!impl_->clock_ok()) return Status::system_error;
    const auto data = packet.bytes();
    if (data.size() < 20 || data.size() > impl_->config.mtu || (std::to_integer<unsigned>(data[0]) >> 4) != 4)
        return Status::invalid_argument;
    ip4_addr_t destination{}; std::memcpy(&destination.addr, data.data() + 16, 4);
    auto* route = ip4_route(&destination);
    if (route != &impl_->interface) return Status::denied;
    auto* buffer = pbuf_alloc(PBUF_RAW, static_cast<u16_t>(data.size()), PBUF_RAM);
    if (!buffer) return Status::exhausted;
    const auto copied = pbuf_take(buffer, data.data(), static_cast<u16_t>(data.size()));
    const auto sent = copied == ERR_OK ? ip4_output_if(buffer, nullptr, LWIP_IP_HDRINCL, 0, 0, 0, route) : copied;
    pbuf_free(buffer);
    if (!impl_->clock_ok()) return Status::system_error;
    return map(sent);
}
Status Owner::schedule(std::uint32_t milliseconds, std::uint64_t token) noexcept {
    if (!impl_ || stack_thread != impl_.get()) return Status::denied;
    if (!impl_->clock_ok()) return Status::system_error;
    if (milliseconds == 0 || milliseconds > UINT32_MAX / 4 || token == 0) return Status::invalid_argument;
    for (auto& timer : impl_->timers) if (!timer.active) {
        timer = {impl_.get(), token, true}; sys_timeout(milliseconds, Impl::timer, &timer); return Status::ok;
    }
    return Status::exhausted;
}
bool Owner::on_stack_thread() noexcept { return stack_thread != nullptr; }
Status Owner::status() const noexcept { return impl_ ? impl_->result.load() : Status::closed; }
bool Owner::ready() const noexcept {
    return impl_ && impl_->running.load() && !impl_->stopping.load() && impl_->result.load() == Status::ok;
}
OwnerStats Owner::stats() const noexcept {
    if (!impl_) return {};
    return {impl_->loops.load(),impl_->timer_checks.load(),impl_->waits.load(),impl_->wakes.load(),
        impl_->commands.load(),impl_->expired.load(),impl_->input.load(),impl_->input_drops.load(),
        impl_->rx_contentions.load(),impl_->queued.load(),impl_->bytes.load(),impl_->peak_queued.load(),impl_->peak_bytes.load()};
}
}
