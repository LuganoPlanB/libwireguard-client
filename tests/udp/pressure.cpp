// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "../stress/quiescence.hpp"
#include "internal/api_handles.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/udp.h"
}
#include <poll.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
using namespace std::chrono_literals;
constexpr std::uint64_t budget = 3000000000;
using Tunnel = std::unique_ptr<wgc_tunnel, decltype(&wgc_release)>;
using Flow = std::unique_ptr<wgc_datagram, decltype(&wgc_udp_release)>;
std::atomic<bool> pressure{};
std::atomic<unsigned> observed_poll{};
thread_local unsigned observe_wait{};
struct Callback { udp_recv_fn fn{}; void* context{}; udp_pcb* pcb{}; } latest, saved;
std::mutex callback_mutex;
bool inject_stale{};
void require(bool ok, const char* message) { if (!ok) throw std::runtime_error(message); }
template<class Predicate> void until(Predicate predicate, const char* message) {
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    while (!predicate()) {
        require(std::chrono::steady_clock::now() < deadline, message);
        std::this_thread::sleep_for(1ms);
    }
}
void pass(const char* name) { std::cout << "PASS " << name << '\n'; }
wgc_address address(std::array<std::uint8_t, 4> bytes) {
    wgc_address out{}; out.family = WGC_IPV4; std::copy(bytes.begin(), bytes.end(), out.octets); return out;
}
const wgc_endpoint remote{address({10,77,0,1}), 7010, 0};
struct Input {
    std::array<std::uint8_t,32> private_key{}, peer_key{};
    wgc_address local{address({10,77,0,2})};
    wgc_prefix allowed{address({10,77,0,1}), 32};
    wgc_config config{};
    Input() {
        std::string first, second; unsigned port{};
        require(static_cast<bool>(std::cin >> first >> second >> port) && first.size() == 64 && second.size() == 64 && port && port <= 65535, "synthetic input");
        for (std::size_t i = 0; i < 32; ++i) {
            private_key[i] = static_cast<std::uint8_t>(std::stoul(first.substr(i*2,2), nullptr, 16));
            peer_key[i] = static_cast<std::uint8_t>(std::stoul(second.substr(i*2,2), nullptr, 16));
        }
        std::fill(first.begin(), first.end(), '\0'); std::fill(second.begin(), second.end(), '\0');
        config.size = sizeof(config); config.version = WGC_ABI_VERSION;
        config.private_key = private_key.data(); config.private_key_size = 32;
        config.peer_key = peer_key.data(); config.peer_key_size = 32;
        config.local_addresses = &local; config.local_address_count = 1;
        config.allowed_prefixes = &allowed; config.allowed_prefix_count = 1; config.mtu = 1420;
        config.peer = {address({127,0,0,1}), static_cast<std::uint16_t>(port), 0};
    }
    ~Input() { std::fill(private_key.begin(), private_key.end(), 0); std::fill(peer_key.begin(), peer_key.end(), 0); }
};
Tunnel tunnel(Input& input) {
    wgc_tunnel* out{}; require(wgc_open(&input.config, &out) == WGC_OK && out, "open tunnel"); return {out,wgc_release};
}
Flow open(wgc_tunnel* parent) {
    wgc_datagram* out{}; require(wgc_udp_open(parent, &remote, &out) == WGC_OK && out, "open UDP"); return {out,wgc_udp_release};
}
wgc::DatagramStats stats(const Flow& flow) { return flow->flow->stats(); }
wgc::DatagramQueueStats queues(wgc_tunnel* parent) {
    wgc::DatagramQueueStats out; require(parent->tunnel.datagram_stats(out) == wgc::Status::ok, "queue snapshot"); return out;
}
void retire(Flow& flow) {
    require(wgc_udp_cancel(flow.get()) == WGC_OK, "cancel flow");
    until([&] { return stats(flow).retired; }, "owner retirement"); flow.reset();
}
void command(wgc_datagram* flow, std::uint8_t operation, unsigned count = 0, unsigned size = 0) {
    const std::array<std::uint8_t,5> bytes{operation,static_cast<std::uint8_t>(count>>8),static_cast<std::uint8_t>(count),static_cast<std::uint8_t>(size>>8),static_cast<std::uint8_t>(size)};
    require(wgc_udp_send(flow, bytes.data(), bytes.size(), budget) == WGC_OK, "control send");
}
std::vector<std::uint8_t> receive(wgc_datagram* flow) {
    std::array<std::uint8_t,1420> bytes{}; std::size_t count{}; wgc_endpoint source{};
    require(wgc_udp_recv(flow, bytes.data(), bytes.size(), &count, &source, budget) == WGC_OK, "receive control");
    require(std::memcmp(&source, &remote, sizeof(source)) == 0, "control sender");
    return {bytes.begin(), bytes.begin()+count};
}
void empty(wgc_datagram* flow) {
    std::uint8_t byte = 0xa5; std::size_t count = 99; wgc_endpoint source{};
    require(wgc_udp_recv(flow, &byte, 1, &count, &source, 0) == WGC_TIMEOUT && count == 0 && byte == 0xa5, "no trailing datagram");
}
struct Tcp {
    wgc_stream* stream{};
    std::atomic<bool> stopped{}, failed{};
    std::atomic<std::uint64_t> rounds{};
    std::thread worker;
    explicit Tcp(wgc_tunnel* parent) {
        auto endpoint = remote; endpoint.port = 7007;
        require(wgc_dial(parent, &endpoint, budget, &stream) == WGC_OK, "concurrent TCP dial");
        worker = std::thread([this] {
            std::array<std::uint8_t,256> sent{}, received{};
            for (std::size_t i=0;i<sent.size();++i) sent[i]=static_cast<std::uint8_t>(i*31);
            while (!stopped.load()) {
                std::size_t written{}, read{};
                while (written < sent.size()) {
                    std::size_t count{};
                    if (wgc_write(stream,sent.data()+written,sent.size()-written,&count,budget)!=WGC_OK || !count) { failed.store(!stopped.load()); return; }
                    written+=count;
                }
                while (read < received.size()) {
                    std::size_t count{};
                    if (wgc_read(stream,received.data()+read,received.size()-read,&count,budget)!=WGC_OK || !count) { failed.store(!stopped.load()); return; }
                    read+=count;
                }
                if (sent!=received) { failed.store(true); return; }
                rounds.fetch_add(1);
            }
        });
    }
    void progress() {
        const auto before=rounds.load(); until([&] { return failed.load() || rounds.load()>before+2; }, "TCP progress under UDP pressure");
        require(!failed.load(), "TCP bytes under UDP pressure");
    }
    ~Tcp() { stopped.store(true); if (stream) (void)wgc_stream_cancel(stream); if (worker.joinable()) worker.join(); wgc_stream_release(stream); }
};
struct PressureReset { ~PressureReset() { pressure.store(false); } };
struct Pending {
    wgc_datagram* flow;
    unsigned mask;
    std::atomic<wgc_error> result{WGC_INTERNAL};
    std::thread thread;
    Pending(wgc_datagram* value, bool send) : flow(value), mask(send ? 2U : 1U) {
        observed_poll.fetch_and(~mask);
        thread=std::thread([this,send] {
            observe_wait=mask;
            std::uint8_t byte=0xfa; std::size_t count{}; wgc_endpoint source{};
            result.store(send ? wgc_udp_send(flow,&byte,1,UINT64_C(5000000000)) : wgc_udp_recv(flow,&byte,1,&count,&source,UINT64_C(5000000000)));
            observe_wait=0;
        });
    }
    void blocked() { until([&] { return (observed_poll.load() & mask) != 0; }, "actual native UDP waiter poll"); }
    void finish() { if (thread.joinable()) thread.join(); }
    ~Pending() { if (thread.joinable()) { (void)wgc_udp_cancel(flow); thread.join(); } }
};
void loss(wgc_tunnel* parent) {
    Tcp tcp(parent); tcp.progress();
    auto flow=open(parent); command(flow.get(),1);
    for (const auto byte : {0,1,1,3,2,255}) {
        require(receive(flow.get())==std::vector<std::uint8_t>{static_cast<std::uint8_t>(byte)}, "preserve UDP duplicate/reorder and deliberate gap");
        // Progress and byte checks occur before consuming the next queued UDP
        // message, so a completed later TCP echo cannot mask starvation here.
        tcp.progress();
    }
    std::cout << "TCP_PROGRESS phase=loss rounds=" << tcp.rounds.load() << '\n';
    empty(flow.get()); pass("loss-duplicate-reorder");
}
void pressure_cases(wgc_tunnel* parent) {
    Tcp tcp(parent); PressureReset reset; tcp.progress();
    {
        auto flow=open(parent); pressure.store(true);
        std::array<std::uint8_t,1392> data{}; data.fill(0xf0);
        for (int i=0;i<8;++i) require(wgc_udp_send(flow.get(),data.data(),data.size(),budget)==WGC_OK,"fill per-flow TX");
        require(wgc_udp_send(flow.get(),data.data(),data.size(),0)==WGC_RESOURCE,"immediate local send pressure");
        const auto start=std::chrono::steady_clock::now();
        require(wgc_udp_send(flow.get(),data.data(),data.size(),UINT64_C(50000000))==WGC_TIMEOUT,"finite send-pressure deadline");
        require(std::chrono::steady_clock::now()-start<500ms,"bounded send deadline");
        Pending pending(flow.get(),true); pending.blocked();
        require(wgc_udp_send(flow.get(),nullptr,0,0)==WGC_BUSY,"one writer");
        tcp.progress(); require(wgc_udp_cancel(flow.get())==WGC_OK,"cancel blocked send"); pending.finish();
        require(pending.result.load()==WGC_CANCELED,"blocked send canceled");
        until([&] { return stats(flow).retired; },"retire full TX");
        const auto s=stats(flow); require(s.accepted==8 && s.write_messages==0 && s.send_pressure>=3 && s.stack_pressure>0,"local pressure counters and purge");
        pressure.store(false); pass("per-flow-send-pressure-timeout-cancel-TCP");
    }
    {
        auto flow=open(parent); Pending pending(flow.get(),false); pending.blocked();
        std::size_t count=99; wgc_endpoint source{};
        require(wgc_udp_recv(flow.get(),nullptr,0,&count,&source,0)==WGC_BUSY && count==0,"one reader");
        require(wgc_udp_cancel(flow.get())==WGC_OK,"cancel blocked receive"); pending.finish();
        require(pending.result.load()==WGC_CANCELED,"blocked receive canceled");
        require(wgc_udp_send(flow.get(),nullptr,0,0)==WGC_CANCELED,"sticky UDP cancel");
        retire(flow); pass("blocked-receive-cancel-busy");
    }
    {
        pressure.store(true); std::vector<Flow> flows;
        for (int i=0;i<17;++i) flows.push_back(open(parent));
        for (int i=0;i<16;++i) for (int j=0;j<8;++j) require(wgc_udp_send(flows[i].get(),nullptr,0,budget)==WGC_OK,"fill total TX message cap");
        require(wgc_udp_send(flows[16].get(),nullptr,0,0)==WGC_RESOURCE,"total TX message pressure");
        const auto q=queues(parent); require(q.write_messages==128 && q.write_bytes==0 && q.write_peak_messages==128,"total TX message accounting");
        tcp.progress(); for (auto& f:flows) retire(f); pressure.store(false); pass("total-send-message-cap-TCP");
    }
    {
        pressure.store(true); std::vector<Flow> flows;
        for (int i=0;i<4;++i) flows.push_back(open(parent));
        std::array<std::uint8_t,1392> bytes{}; bytes.fill(0xf0);
        for (int i=0;i<23;++i) require(wgc_udp_send(flows[i/8].get(),bytes.data(),bytes.size(),budget)==WGC_OK,"fill total TX byte cap");
        require(wgc_udp_send(flows[2].get(),bytes.data(),bytes.size(),0)==WGC_RESOURCE,"total TX byte refusal");
        require(wgc_udp_send(flows[2].get(),bytes.data(),752,budget)==WGC_OK,"exact total TX byte cap");
        require(wgc_udp_send(flows[3].get(),bytes.data(),1,0)==WGC_RESOURCE,"total TX byte plus one");
        require(queues(parent).write_bytes==32768,"exact TX byte accounting");
        tcp.progress(); for (auto& f:flows) retire(f); pressure.store(false); pass("total-send-byte-cap-TCP");
    }
    {
        auto flow=open(parent); command(flow.get(),2,64,1);
        until([&] { const auto s=stats(flow); return s.received+s.dropped>=64; },"full peer burst observed");
        const auto s=stats(flow); require(s.received==8 && s.dropped==56 && s.receive_messages==8 && s.receive_peak==8,"per-flow RX overflow counters");
        tcp.progress(); for (int i=0;i<8;++i) require(receive(flow.get())==std::vector<std::uint8_t>{static_cast<std::uint8_t>(i)},"flood keeps exact FIFO prefix");
        empty(flow.get()); retire(flow); pass("per-flow-receive-flood-TCP");
    }
    {
        std::vector<Flow> flows; for (int i=0;i<17;++i) flows.push_back(open(parent));
        for (int i=0;i<17;++i) {
            command(flows[i].get(),2,8,0);
            until([&,i] { const auto s=stats(flows[i]); return s.received+s.dropped>=8; },"total RX burst observed");
        }
        const auto q=queues(parent); require(q.receive_messages==128 && q.receive_bytes==0,"total RX message cap");
        require(stats(flows[16]).received==0 && stats(flows[16]).dropped==8,"global RX overflow counted");
        tcp.progress(); for (auto& f:flows) retire(f); pass("total-receive-message-cap-TCP");
    }
    {
        std::vector<Flow> flows; for (int i=0;i<4;++i) flows.push_back(open(parent));
        for (int i=0;i<3;++i) {
            command(flows[i].get(),2,8,1392);
            until([&,i] { const auto s=stats(flows[i]); return s.received+s.dropped>=8; },"RX byte burst observed");
        }
        require(queues(parent).receive_bytes==32016 && queues(parent).receive_messages==23,"total RX byte cap");
        require(stats(flows[2]).received==7 && stats(flows[2]).dropped==1,"RX byte overflow counted");
        command(flows[2].get(),2,1,752);
        until([&] { const auto s=stats(flows[2]); return s.received+s.dropped>=9; },"exact RX byte boundary observed");
        require(queues(parent).receive_bytes==32768 && queues(parent).receive_messages==24,"exact total RX byte cap");
        command(flows[3].get(),2,1,1);
        until([&] { return stats(flows[3]).dropped==1; },"RX byte plus one dropped");
        require(stats(flows[3]).received==0 && queues(parent).receive_bytes==32768,"RX byte plus one preserves cap");
        tcp.progress(); for (auto& f:flows) retire(f); pass("total-receive-byte-cap-TCP");
    }
    {
        std::vector<Flow> flows; for (int i=0;i<32;++i) flows.push_back(open(parent));
        wgc_datagram* extra{}; require(wgc_udp_open(parent,&remote,&extra)==WGC_RESOURCE && !extra,"32 charged contexts");
        for (auto& f:flows) require(wgc_udp_cancel(f.get())==WGC_OK,"cancel charged contexts");
        until([&] { return std::all_of(flows.begin(),flows.end(),[](auto& f) { return stats(f).retired; }); },"retained contexts retired");
        require(wgc_udp_open(parent,&remote,&extra)==WGC_RESOURCE && !extra,"retained canceled contexts stay charged");
        const auto old=stats(flows[0]).local_port; flows[0].reset(); flows[0]=open(parent);
        require(stats(flows[0]).local_port!=old,"no same-generation source port reuse");
        tcp.progress(); for (auto& f:flows) retire(f); pass("context-budget-and-port-retirement");
    }
    until([&] { const auto q=queues(parent); return q.receive_messages==0 && q.write_messages==0 && q.receive_bytes==0 && q.write_bytes==0; },"all queue charges released");
    const auto q=queues(parent); require(q.receive_peak_messages<=128 && q.write_peak_messages<=128 && q.receive_peak_bytes<=32768 && q.write_peak_bytes<=32768 && q.dropped>=65 && q.send_pressure>=5,"bounded global peaks and loss counters");
    tcp.progress(); std::cout << "TCP_PROGRESS rounds=" << tcp.rounds.load() << '\n'; pass("all-pressure-cleanup-and-TCP");
}
void reuse(wgc_tunnel* parent) {
    Tcp tcp(parent);
    auto old=open(parent); command(old.get(),3); require(receive(old.get())==std::vector<std::uint8_t>{0x30},"hold acknowledgement");
    until([&] { return stats(old).receive_messages==1; },"old queued message");
    { std::lock_guard lock(callback_mutex); saved=latest; }
    const auto port=stats(old).local_port;
    require(wgc_udp_cancel(old.get())==WGC_OK,"cancel old tuple"); until([&] { return stats(old).retired; },"old tuple retired");
    auto fresh=open(parent);
    { std::lock_guard lock(callback_mutex); require(saved.pcb==latest.pcb,"actual lwIP PCB address reuse"); inject_stale=true; }
    require(stats(fresh).local_port!=port,"new tuple keeps source port distinct");
    command(fresh.get(),4); require(receive(fresh.get())==std::vector<std::uint8_t>{0x40},"late old tuple cannot reach fresh flow");
    empty(fresh.get()); require(stats(old).stale_callbacks==1 && stats(old).receive_messages==0,"stale callback and queued payload rejected");
    tcp.progress(); pass("PCB-reuse-late-reply-and-stale-callback");
}
void generation(Input& input) {
    auto parent=tunnel(input); auto old=open(parent.get());
    command(old.get(),3); require(receive(old.get())==std::vector<std::uint8_t>{0x30},"old peer acknowledged");
    until([&] { return stats(old).receive_messages==1; },"old peer queued data");
    auto waiting=open(parent.get());
    const auto port=stats(old).local_port;
    Pending pending(waiting.get(),false); pending.blocked();
    auto writing=open(parent.get()); pressure.store(true);
    for (int i=0;i<8;++i) require(wgc_udp_send(writing.get(),nullptr,0,budget)==WGC_OK,"parent-close full send queue");
    { std::lock_guard lock(callback_mutex); saved=latest; }
    Pending sender(writing.get(),true); sender.blocked();
    require(wgc_close(parent.get())==WGC_OK,"close with blocked receive"); pending.finish();
    sender.finish(); pressure.store(false);
    require(pending.result.load()==WGC_CANCELED,"parent close settles pending receive");
    require(sender.result.load()==WGC_CANCELED && stats(writing).write_messages==0,"parent close settles pending send and purges queue");
    require(stats(old).retired && stats(old).receive_messages==0,"parent purges old queue");
    parent.reset(); pass("close-settles-pending-and-purges-generation");
    Input changed; require(changed.private_key!=input.private_key && changed.peer_key!=input.peer_key && changed.config.peer.port!=input.config.peer.port,"different provisioned peer configuration");
    auto next=tunnel(changed); Tcp tcp(next.get()); tcp.progress();
    auto fresh=open(next.get());
    require(stats(fresh).local_port==port,"actual inner tuple port reuse across generations");
    tcp.progress();
    { std::lock_guard lock(callback_mutex); require(saved.pcb==latest.pcb,"actual cross-generation PCB reuse"); inject_stale=true; }
    command(fresh.get(),1);
    for (const auto byte : {0,1,1,3,2,255}) {
        require(receive(fresh.get())==std::vector<std::uint8_t>{static_cast<std::uint8_t>(byte)},"fresh peer replies isolated");
        tcp.progress();
    }
    empty(fresh.get()); require(stats(writing).stale_callbacks==1,"old manager stale callback rejected");
    std::size_t count=99; wgc_endpoint source{};
    require(wgc_udp_recv(old.get(),nullptr,0,&count,&source,0)==WGC_CLOSED && count==0,"old handle cannot reach new generation");
    std::cout << "TCP_PROGRESS phase=reopened-port-reuse rounds=" << tcp.rounds.load() << '\n';
    pass("actual-port-reuse-with-changed-peer");
}
}
extern "C" int __real_poll(pollfd*,nfds_t,int);
extern "C" int __wrap_poll(pollfd* fds,nfds_t count,int timeout) {
    if (observe_wait && timeout!=0) observed_poll.fetch_or(observe_wait);
    return __real_poll(fds,count,timeout);
}
extern "C" void __real_wgc_private_udp_recv(udp_pcb*,udp_recv_fn,void*);
extern "C" void __wrap_wgc_private_udp_recv(udp_pcb* pcb,udp_recv_fn fn,void* arg) {
    if (fn) { std::lock_guard lock(callback_mutex); latest={fn,arg,pcb}; }
    __real_wgc_private_udp_recv(pcb,fn,arg);
}
extern "C" err_t __real_wgc_private_udp_send(udp_pcb*,pbuf*);
extern "C" err_t __wrap_wgc_private_udp_send(udp_pcb* pcb,pbuf* packet) {
    if (pressure.load()) return ERR_MEM;
    Callback stale;
    { std::lock_guard lock(callback_mutex); if (inject_stale) { stale=saved; inject_stale=false; } }
    if (stale.fn) {
        ip_addr_t address{}; IP_SET_TYPE_VAL(address,IPADDR_TYPE_V4);
        std::memcpy(&ip_2_ip4(&address)->addr,remote.address.octets,4);
        auto* p=pbuf_alloc(PBUF_RAW,1,PBUF_RAM);
        if (!p) return ERR_MEM;
        const std::uint8_t byte=0x55; (void)pbuf_take(p,&byte,1);
        stale.fn(stale.context,pcb,p,&address,remote.port);
    }
    return __real_wgc_private_udp_send(pcb,packet);
}
int main(int argc,char** argv) {
    try {
        // TSan starts its runtime helper lazily at the first thread creation.
        require(test_quiescence::warm_runtime(), "runtime warmup task settlement");
        require(argc==2,"mode required"); const std::string mode=argv[1]; Input input;
        const auto descriptors=std::distance(std::filesystem::directory_iterator("/proc/self/fd"),std::filesystem::directory_iterator{});
        const auto threads=std::distance(std::filesystem::directory_iterator("/proc/self/task"),std::filesystem::directory_iterator{});
        {
            PressureReset reset;
            if (mode=="generation") generation(input);
            else {
                auto parent=tunnel(input);
                if (mode=="loss") loss(parent.get());
                else if (mode=="pressure") pressure_cases(parent.get());
                else if (mode=="reuse") reuse(parent.get());
                else require(false,"unknown mode");
            }
        }
        until([&] { return std::distance(std::filesystem::directory_iterator("/proc/self/task"),std::filesystem::directory_iterator{})==threads; },"thread baseline");
        require(std::distance(std::filesystem::directory_iterator("/proc/self/fd"),std::filesystem::directory_iterator{})==descriptors,"descriptor baseline");
        pass("descriptor-thread-and-held-operation-cleanup"); return 0;
    } catch (const std::exception& e) { pressure.store(false); std::cerr << "FAIL " << e.what() << '\n'; return 1; }
}
