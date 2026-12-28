// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "limits_bridge.h"
#include "profile.h"
#include "config.hpp"
#include "dns.hpp"
#include "datagram.hpp"
#include "stream.hpp"
#include "internal/tunnel.hpp"
#include "internal/policy.hpp"
#include "packets.hpp"
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <limits>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <thread>
#include <vector>

namespace {
std::mutex mutex;
std::condition_variable changed;
unsigned entered{};
bool released{}, expired{};
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
constexpr std::optional<std::size_t> multiply(std::size_t a, std::size_t b) {
    if (b && a > std::numeric_limits<std::size_t>::max()/b) return {};
    return a*b;
}
constexpr std::optional<std::size_t> add(std::size_t a, std::size_t b) {
    if (b > std::numeric_limits<std::size_t>::max()-a) return {};
    return a+b;
}
static_assert(!multiply(std::numeric_limits<std::size_t>::max(),2));
static_assert(!add(std::numeric_limits<std::size_t>::max(),1));
static_assert(multiply(32,16384).value() == 524288);
void queue_boundaries(const wgc::ConfigView& view) {
    wgc::PacketPolicy policy(view); wgc::Packets packets;
    require(packets.initialize(view,policy,{})==wgc::Status::ok,"packet adapter initialize");
    std::array<std::byte,20> bytes{}; bytes[0]=std::byte{0x45};
    for (std::size_t i=0;i<view.queue_packet_limit+1;++i) {
        wgc::Packet packet; require(wgc::Packet::copy(bytes,bytes.size(),packet)==wgc::Status::ok,"packet ownership");
        require(packets.ingress(std::move(packet))==(i<view.queue_packet_limit?wgc::Status::ok:wgc::Status::exhausted),"actual ingress256/257");
    }
    require(packets.stats(false).packets==view.queue_packet_limit && packets.stats(false).bytes==view.queue_packet_limit*bytes.size(),"exact ingress occupancy");
    packets.cancel(); require(packets.stats(false).packets==0 && packets.stats(false).bytes==0,"packet close purges quota");
    for (const std::size_t size : {std::size_t{4096},std::size_t{65536}}) {
        wgc::Owner owner; wgc::OwnerCallbacks callbacks{};
        callbacks.command=[](void*,std::uint64_t,wgc::Status,std::span<const std::byte>) {};
        callbacks.transmit=[](void*,wgc::Packet) noexcept {return wgc::Status::ok;};
        require(owner.start(view,callbacks)==wgc::Status::ok,"bounded command owner start");
        std::vector<std::byte> payload(size,std::byte{0x3a});
        const auto cap=view.queue_byte_limit/size;
        for(std::size_t i=0;i<cap+1;++i) {
            wgc::OwnerCommand command; command.token=i+1; command.ready={std::numeric_limits<std::uint64_t>::max()-1};
            require(wgc::Packet::copy(payload,size,command.payload)==wgc::Status::ok,"command owned payload");
            require(owner.post(std::move(command))==(i<cap?wgc::Status::ok:wgc::Status::exhausted),"actual command slot/byte cap and plus one");
        }
        require(owner.stats().queued==cap && owner.stats().bytes==view.queue_byte_limit,"exact command occupancy");
        owner.stop();
    }
}
}
extern "C" wgc::Status __wrap__ZN3wgc3dns6lookupERNS_6TunnelERKNS_10ConfigViewESt17basic_string_viewIcSt11char_traitsIcEENS_13AddressFamilyENS_8DeadlineESt4spanINS_7AddressELm18446744073709551615EERm(
    wgc::Tunnel&, const wgc::ConfigView&, std::string_view, wgc::AddressFamily, wgc::Deadline, std::span<wgc::Address>, std::size_t& count) noexcept {
    std::unique_lock lock(mutex); ++entered; changed.notify_all();
    if (!changed.wait_for(lock,std::chrono::seconds(3),[]{return released;})) expired=true;
    count=0; return wgc::Status::cancelled;
}
int main() {
    example_profile profile{};
    struct Wipe { example_profile& p; ~Wipe() { example_wipe(&p,sizeof(p)); } } wipe{profile};
    wgc_tunnel* tunnel{};
    struct Close { wgc_tunnel*& p; ~Close() { if (p) { (void)wgc_close(p); wgc_release(p); } } } close{tunnel};
    try {
        require(example_load(&profile,1),"synthetic provisioning");
        std::unique_ptr<wgc::ConfigSnapshot> snapshot;
        require(wgc::make_config_snapshot(&profile.config,snapshot)==WGC_OK,"snapshot");
        const auto view=snapshot->view();
        require(view.queue_packet_limit==256 && view.queue_byte_limit==1048576,"qualified packet caps changed");
        wgc_test_resource_sizes vendor{};
        require(!wgc_test_resources(&vendor),"actual engine pool limit/limit+1/reuse/free");
        require(vendor.tcp_pcbs==wgc::stream_limit && vendor.udp_pcbs==wgc::datagram_limit,"stack flow limits changed");
        const auto tcp=multiply(wgc::stream_limit,wgc::stream_receive_capacity+wgc::stream_write_capacity).value();
        const auto udp=multiply(multiply(wgc::datagram_limit,2*wgc::datagram_queue_limit).value(),wgc::datagram_payload_capacity).value();
        const auto rings=multiply(2,view.queue_byte_limit).value();
        const auto engine=multiply(vendor.pool_cap,add(vendor.outbound,vendor.inbound).value()).value();
        const auto payload=add(add(tcp,udp).value(),add(rings,view.queue_byte_limit).value()).value();
        const auto combined=add(payload,engine).value();
        std::printf("LIMITS={\"tcpContexts\":%zu,\"udpContextsIncludingDNS\":%zu,\"pendingLookups\":%u,\"tcpPayloadBacking\":%zu,\"udpPayloadBacking\":%zu,\"udpLogicalMessagesEachDirection\":%zu,\"udpLogicalBytesEachDirection\":%zu,\"packetSlotsEachDirection\":%zu,\"packetBackingEachDirection\":%zu,\"commandSlots\":%zu,\"commandPayloadCap\":%zu,\"engineElementsEachDirection\":%zu,\"outboundElementBytes\":%zu,\"inboundElementBytes\":%zu,\"handshakeElementBytes\":%zu,\"handshakeSlots\":%zu,\"engineElementBackingCap\":%zu,\"payloadAndEngineElementCap\":%zu,\"lwipHeap\":%zu,\"tcpSegments\":%zu}\n",
            wgc::stream_limit,wgc::datagram_limit,wgc::dns::maximum_lookups,tcp,udp,wgc::datagram_total_message_limit,wgc::datagram_total_byte_limit,
            view.queue_packet_limit,view.queue_byte_limit,view.queue_packet_limit,view.queue_byte_limit,vendor.pool_cap,vendor.outbound,vendor.inbound,
            vendor.handshake,vendor.handshake_slots,engine,combined,vendor.lwip_heap,vendor.tcp_segments);
        queue_boundaries(view);
        snapshot.reset(); require(wgc_open(&profile.config,&tunnel)==WGC_OK,"open");
        const wgc_endpoint endpoint{profile.resolver.address,7007,0};
        std::array<wgc_datagram*,32> flows{};
        struct Flows { std::array<wgc_datagram*,32>& values; ~Flows() {for(auto* p:values)wgc_udp_release(p);} } cleanup{flows};
        for(auto& flow:flows)require(wgc_udp_open(tunnel,&endpoint,&flow)==WGC_OK,"actual UDP32 slots");
        wgc_datagram* extra=reinterpret_cast<wgc_datagram*>(std::uintptr_t{1});
        require(wgc_udp_open(tunnel,&endpoint,&extra)==WGC_RESOURCE && !extra,"UDP33 RESOURCE with null output");
        for(auto& flow:flows) {wgc_udp_release(flow);flow=nullptr;}
        std::atomic<unsigned> finished{}, resource{}, canceled{};
        std::atomic<bool> output_ok{true};
        std::vector<std::jthread> threads;
        struct Release { ~Release() { std::lock_guard lock(mutex); released=true; changed.notify_all(); } } release;
        for (unsigned i=0;i<wgc::dns::maximum_lookups+1;++i) threads.emplace_back([&] {
            std::array<wgc_address,16> answers{}; std::memset(answers.data(),0x5a,sizeof(answers)); const auto before=answers;
            std::size_t count=99; constexpr char name[]="bounded.dns.example.test";
            const auto result=wgc_resolve(tunnel,name,sizeof(name)-1,4,answers.data(),answers.size(),&count,UINT64_C(6000000000));
            if (count || std::memcmp(answers.data(),before.data(),sizeof(answers))) output_ok=false;
            if (result==WGC_RESOURCE) ++resource;
            if (result==WGC_CANCELED) ++canceled;
            ++finished; changed.notify_all();
        });
        bool saturated;
        { std::unique_lock lock(mutex); saturated=changed.wait_for(lock,std::chrono::seconds(2),[&]{return entered==32 && finished==1;}); released=true; changed.notify_all(); }
        for(auto& thread:threads) thread.join();
        require(saturated && !expired && finished==33 && resource==1 && canceled==32 && output_ok,"lookup32 admission /33 RESOURCE / exact settlement");
        std::array<wgc_address,1> answers{}; std::size_t count{}; constexpr char name[]="reused.dns.example.test";
        require(wgc_resolve(tunnel,name,sizeof(name)-1,4,answers.data(),answers.size(),&count,UINT64_C(1000000000))==WGC_CANCELED && entered==33,"lookup slot reusable after settlement");
        require(wgc_close(tunnel)==WGC_OK,"close");wgc_release(tunnel);tunnel=nullptr;
        std::puts("SUMMARY={\"executed\":1,\"passed\":1,\"failed\":0,\"skipped\":0,\"observedPendingCalls\":32}");return 0;
    } catch (const std::exception& e) {std::fprintf(stderr,"limit failure=%s\n",e.what());return 1;}
}
