// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "internal/owner.hpp"
#include "internal/runtime.hpp"
#include "packet_validation.hpp"
#include "vendor_driver.h"
#include "../platform/network_guard.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/pbuf.h"
#include "lwip/sys.h"
#include "lwip/timeouts.h"
}
#include <time.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cerrno>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <new>
#include <thread>
#include <vector>
#if defined(WGC_WINDOWS_CONTRACT_TEST)
#include "../windows/contract/owner_aliases.h"
#include <cstdlib>
#endif

using namespace wgc;
namespace {
struct Gate {
    std::mutex mutex; std::condition_variable cv;
    bool entered{}, released{}, expired{};
    void hold() {
        std::unique_lock lock(mutex); entered = true; cv.notify_all();
        expired = !cv.wait_for(lock,std::chrono::seconds(2),[&]{return released;});
    }
    bool await() { std::unique_lock lock(mutex); return cv.wait_for(lock,std::chrono::seconds(2),[&]{return entered;}); }
    void release() { std::lock_guard lock(mutex); released = true; cv.notify_all(); }
    void reset() { std::lock_guard lock(mutex); entered = released = expired = false; }
};
struct State;
State* active{};
thread_local bool hold_queue{};
std::atomic<bool> virtual_clock{};
std::atomic<std::uint64_t> nanoseconds{};
std::atomic<int> fail_clock{-1};
std::atomic<int> fail_new{-1};
using Bytes = std::vector<std::byte>;
Bytes ip(bool incoming,std::uint16_t port=40000,unsigned signature=0) {
    Bytes bytes(40,std::byte{}); bytes[0]=std::byte{0x45}; bytes[3]=std::byte{40};
    bytes[8]=std::byte{64};bytes[9]=std::byte{17};bytes[12]=bytes[16]=std::byte{10};
    bytes[incoming?13:17]=std::byte{9};
    bytes[15]=incoming?std::byte{1}:std::byte{2}; bytes[19]=incoming?std::byte{2}:std::byte{1};
    bytes[20]=incoming?std::byte{0}:static_cast<std::byte>(port>>8);bytes[21]=incoming?std::byte{53}:static_cast<std::byte>(port&255);
    bytes[22]=incoming?static_cast<std::byte>(port>>8):std::byte{0};bytes[23]=incoming?static_cast<std::byte>(port&255):std::byte{53};
    bytes[25]=std::byte{20};
    bytes[26]=static_cast<std::byte>(signature>>8);bytes[27]=static_cast<std::byte>(signature&255);
    unsigned sum=0;for(unsigned i=0;i<20;i+=2) sum+=(std::to_integer<unsigned>(bytes[i])<<8)|std::to_integer<unsigned>(bytes[i+1]);
    while(sum>>16)sum=(sum&65535)+(sum>>16);
    sum=(~sum)&65535;bytes[10]=static_cast<std::byte>(sum>>8);bytes[11]=static_cast<std::byte>(sum&255);
    return bytes;
}
void checksum(Bytes& bytes,std::size_t offset,std::size_t length,std::size_t field) {
    bytes[field]=bytes[field+1]=std::byte{};
    unsigned sum=0;for(std::size_t i=offset;i<offset+length;i+=2)
        sum+=(std::to_integer<unsigned>(bytes[i])<<8)|std::to_integer<unsigned>(bytes[i+1]);
    while(sum>>16)sum=(sum&65535)+(sum>>16);
    sum=(~sum)&65535;bytes[field]=static_cast<std::byte>(sum>>8);bytes[field+1]=static_cast<std::byte>(sum&255);
}
Bytes error_quote(std::uint16_t port,unsigned signature) {
    auto packet=ip(true,port);packet.resize(56);packet[3]=std::byte{56};packet[9]=std::byte{1};
    std::fill(packet.begin()+20,packet.end(),std::byte{});packet[20]=std::byte{3};packet[21]=std::byte{3};
    const auto quote=ip(false,port,signature);std::copy_n(quote.begin(),28,packet.begin()+28);
    checksum(packet,0,20,10);checksum(packet,20,36,22);return packet;
}
Packet own(const Bytes& data) {
    Packet packet;
    if(Packet::copy(data,1420,packet)!=Status::ok)throw std::bad_alloc{};
    return packet;
}
struct State {
    struct Custom { pbuf_custom header{}; std::array<std::byte,2048> data{}; bool used{}; State* state{}; };
    Address local{},remote{};Prefix prefix{};ConfigView config{};
    std::mutex mutex;std::condition_variable cv;std::thread::id thread;
    std::atomic<unsigned> bad_thread{}, stack_calls{}, polls{}, transmits{}, gate_rejects{}, input_calls{},
        allocations{}, releases{}, timer_fired{}, failures{}, payload_seen{}, timer_under_load{};
    std::atomic<bool> load_active{};
    std::array<std::atomic<unsigned>,1024> seen{};
    std::array<std::atomic<Status>,1024> outcomes{};
    std::array<std::pair<std::uint64_t,Status>,2048> order{};std::size_t order_count{};
    std::atomic<std::uint16_t> send_port{40000};std::atomic<unsigned> signature{};
    std::atomic<Status> gate_result{Status::ok},operation{Status::ok};
    std::atomic<int> fail_copy{-1};std::atomic<bool> advance_sleep{};
    std::array<std::atomic<Status>,3> bounds{};
    std::atomic<bool> gate_open{true},fail_input{},fail_allocate{},custom{true},hold_poll{};
    Gate command_gate,queue_gate,poll_gate;
    std::array<Custom,8> custom_buffers{};
    Owner owner;
    State() {
        local.octets[0]=remote.octets[0]=prefix.network.octets[0]=std::byte{10};
        local.octets[3]=std::byte{2};remote.octets[1]=std::byte{9};remote.octets[3]=std::byte{1};prefix.length=8;
        config.local_addresses={&local,1};config.allowed={&prefix,1};config.mtu=576;
        config.queue_packet_limit=256;config.queue_byte_limit=1024*1024;active=this;
    }
    ~State(){command_gate.release();queue_gate.release();poll_gate.release();owner.stop();active=nullptr;}
    void trace() {
        ++stack_calls;
        if(!Owner::on_stack_thread())++bad_thread;
        std::lock_guard lock(mutex);
        if(thread==std::thread::id{})thread=std::this_thread::get_id();
        if(thread!=std::this_thread::get_id())++bad_thread;
    }
    template<class Predicate> bool await(Predicate predicate) {
        std::unique_lock lock(mutex);return cv.wait_for(lock,std::chrono::seconds(2),predicate);
    }
    void changed(){std::lock_guard lock(mutex);cv.notify_all();}
    static Status transmit(void* ctx,Packet packet) noexcept {
        auto& self=*static_cast<State*>(ctx);self.trace();
        if(!self.gate_open){++self.gate_rejects;self.changed();return Status::closed;}
        if(self.gate_result!=Status::ok){++self.gate_rejects;self.changed();return self.gate_result.load();}
        const auto result=self.owner.queue_transmit(std::move(packet));
        if(result==Status::ok)++self.transmits;
        self.changed();return result;
    }
    static void command(void* ctx,std::uint64_t token,Status status,std::span<const std::byte> payload) {
        auto& self=*static_cast<State*>(ctx);self.trace();
        if(status==Status::ok){
            if(token==1){
                FlowId id;
                if(self.owner.permit(FlowKind::datagram,{self.local,40000},{self.remote,53},id)!=Status::ok)++self.failures;
                if(self.owner.send_ip(own(ip(false)))!=Status::ok)++self.failures;
            }else if(token==2){
                if(self.owner.send_ip(own(ip(false)))==Status::ok&&!self.gate_open)++self.failures;
            }else if(token==3){if(self.owner.schedule(25,4)!=Status::ok)++self.failures;}
            else if(token==4){++self.timer_fired;if(self.load_active)++self.timer_under_load;}
            else if(token==5){self.command_gate.hold();}
            else if(token==6){++self.seen[6];self.changed();throw std::bad_alloc{};}
            else if(token==7){if(self.owner.schedule(1,6)!=Status::ok)++self.failures;}
            else if(token==8){if(self.owner.schedule(100000,500)!=Status::ok)++self.failures;}
            else if(token==20){FlowId id;self.operation=self.owner.permit(FlowKind::datagram,{self.local,self.send_port.load()},{self.remote,53},id);}
            else if(token==21){self.operation=self.owner.send_ip(own(ip(false,self.send_port.load(),self.signature.load())));}
            else if(token==22){
                self.bounds[0]=self.owner.schedule(0,700);
                self.bounds[1]=self.owner.schedule(UINT32_MAX/4+1,700);
                self.bounds[2]=self.owner.schedule(UINT32_MAX/4,700);
            }
            if(!payload.empty()&&payload[0]==std::byte{0x71})++self.payload_seen;
        }
        {std::lock_guard lock(self.mutex);if(self.order_count<self.order.size())self.order[self.order_count++]={token,status};}
        if(token<self.seen.size()){self.outcomes[token]=status;++self.seen[token];}
        self.changed();
    }
    bool start(){return owner.start(config,{transmit,this,command})==Status::ok;}
    Status post(std::uint64_t token,Deadline ready={},Deadline deadline={UINT64_MAX},Packet packet={}){
        return owner.post({token,ready,deadline,std::move(packet)});
    }
    static void free_custom(pbuf* value) {
        auto& buffer=*reinterpret_cast<Custom*>(value);
        buffer.state->trace();++buffer.state->releases;buffer.used=false;buffer.state->changed();
    }
};
unsigned checks{};
#define CHECK(c) do{++checks;if(!(c)){std::fprintf(stderr,"owner loop check failed line %d\n",__LINE__);return false;}}while(0)
void trace(){if(active)active->trace();}
bool wait_command(State& state,unsigned token){return state.await([&]{return state.seen[token].load()!=0;});}
std::vector<std::pair<std::uint64_t,Status>> ordered(State& s){
    std::lock_guard lock(s.mutex);return {s.order.begin(),s.order.begin()+static_cast<std::ptrdiff_t>(s.order_count)};
}
void clear_order(State& s){std::lock_guard lock(s.mutex);s.order_count=0;}
struct Actor {
    State& state;std::atomic<bool> done{};std::thread thread;
    template<class Function> Actor(State& value,Function function):state(value),thread([this,function]{
        function();done=true;state.changed();}){}
    ~Actor(){if(thread.joinable())(void)join();}
    bool join(){
        state.queue_gate.release();
        const bool settled=state.await([&]{return done.load();});
        if(!settled)owner_tun_cancel(state.owner.packet_ops());
        thread.join();return settled;
    }
};
bool idle() {
    State s;CHECK(s.start());CHECK(s.await([&]{return s.polls.load()>0;}));
    const auto loops=s.owner.stats().loops;
    const auto polls=s.polls.load();
    {std::unique_lock lock(s.mutex);s.cv.wait_for(lock,std::chrono::milliseconds(25));}
    CHECK(s.owner.stats().loops==loops&&s.polls==polls);
    s.hold_poll=true;s.poll_gate.reset();CHECK(s.post(100)==Status::ok);CHECK(s.poll_gate.await());
    CHECK(s.post(101)==Status::ok);s.poll_gate.release();CHECK(wait_command(s,101));
    CHECK(s.owner.status()==Status::ok&&s.bad_thread==0);
    s.owner.stop();CHECK(s.allocations==s.releases);return true;
}
bool admission() {
    {
        State s;PacketPolicy policy(s.config);FlowId flow;
        CHECK(policy.permit_flow(InnerProtocol::udp,{s.local,40000},{s.remote,53},flow)==Status::ok);
        PacketPolicy::Transmission a,b;
        CHECK(policy.prepare_transmit(ip(false),a)==Status::ok&&policy.counters().transmitted==0);
        CHECK(policy.validate(PacketDirection::receive_authenticated,ip(true),flow)==Status::denied);
        CHECK(policy.commit_transmit(a)==Status::ok&&policy.counters().transmitted==1);
        CHECK(policy.prepare_transmit(ip(false,40000,1),b)==Status::ok&&policy.counters().transmitted==1);
        CHECK(policy.validate(PacketDirection::receive_authenticated,error_quote(40000,0),flow)==Status::ok);
        CHECK(policy.validate(PacketDirection::receive_authenticated,error_quote(40000,1),flow)==Status::denied);
        PacketPolicy::Transmission moved(std::move(b));
        CHECK(policy.commit_transmit(b)==Status::invalid_argument);
        CHECK(policy.commit_transmit(moved)==Status::ok&&policy.counters().transmitted==2);
        CHECK(policy.commit_transmit(moved)==Status::invalid_argument&&policy.counters().transmitted==2);
        CHECK(policy.validate(PacketDirection::receive_authenticated,error_quote(40000,1),flow)==Status::ok);
        CHECK(policy.validate(PacketDirection::receive_authenticated,error_quote(40000,0),flow)==Status::denied);
    }
    for(unsigned mode=0;mode<4;++mode){
        State s;if(mode==3)s.config.queue_packet_limit=1;
        CHECK(s.start());
        if(mode==3){CHECK(s.post(1)==Status::ok&&wait_command(s,1));s.send_port=40001;}
        CHECK(s.post(20)==Status::ok&&wait_command(s,20)&&s.operation==Status::ok);
        auto arm=[&]{if(mode<2)s.fail_copy=static_cast<int>(mode);else if(mode==2)s.gate_result=Status::exhausted;};
        auto send=[&]{s.seen[21]=0;return s.post(21)==Status::ok&&wait_command(s,21);};
        auto drain=[&]{std::array<std::uint8_t,608> buffer{};
            while(s.owner.packet_occupancy(true)!=0)if(owner_tun_read(s.owner.packet_ops(),buffer.data(),608,16)<=0)return false;
            return true;};
        arm();CHECK(send()&&s.operation==Status::exhausted);s.gate_result=Status::ok;
        CHECK(s.owner.receive(own(ip(true,s.send_port.load())))==Status::ok);
        CHECK(s.await([&]{return s.owner.stats().input_drops==1;}));CHECK(s.input_calls==0);
        if(mode==3)CHECK(drain());
        CHECK(send()&&s.operation==Status::ok);
        CHECK(s.owner.receive(own(ip(true,s.send_port.load())))==Status::ok);
        CHECK(s.await([&]{return s.owner.stats().input==1;}));
        s.signature=1;arm();CHECK(send()&&s.operation==Status::exhausted);s.gate_result=Status::ok;
        CHECK(s.owner.receive(own(error_quote(s.send_port.load(),0)))==Status::ok);
        CHECK(s.await([&]{return s.owner.stats().input==2;}));
        CHECK(s.owner.receive(own(error_quote(s.send_port.load(),1)))==Status::ok);
        CHECK(s.await([&]{return s.owner.stats().input_drops==2;}));
        if(mode==3)CHECK(drain());
        CHECK(send()&&s.operation==Status::ok);
        CHECK(s.owner.receive(own(error_quote(s.send_port.load(),1)))==Status::ok);
        CHECK(s.await([&]{return s.owner.stats().input==3;}));
        CHECK(s.owner.receive(own(error_quote(s.send_port.load(),0)))==Status::ok);
        CHECK(s.await([&]{return s.owner.stats().input_drops==3;}));
        s.owner.stop();CHECK(s.allocations==s.releases&&s.bad_thread==0);
    }
    return true;
}
bool ordering() {
    State s;s.config.queue_packet_limit=4;CHECK(s.start());
    for(unsigned round=0;round<12;++round){
        clear_order(s);s.command_gate.reset();s.seen[5]=0;
        CHECK(s.post(5)==Status::ok&&s.command_gate.await());
        const unsigned a=100+round*2,b=a+1;
        CHECK(s.post(a)==Status::ok&&s.post(b)==Status::ok);
        s.command_gate.release();CHECK(wait_command(s,b));
        const std::vector<std::pair<std::uint64_t,Status>> expected{{5,Status::ok},{a,Status::ok},{b,Status::ok}};
        CHECK(ordered(s)==expected);
    }
    clear_order(s);s.command_gate.reset();s.seen[5]=0;
    CHECK(s.post(5)==Status::ok&&s.command_gate.await());
    CHECK(s.post(601)==Status::ok);
    CHECK(s.post(600,{UINT64_MAX},{UINT64_MAX})==Status::ok);
    CHECK(s.post(602)==Status::ok);s.command_gate.release();CHECK(wait_command(s,602));
    const std::vector<std::pair<std::uint64_t,Status>> ready{{5,Status::ok},{601,Status::ok},{602,Status::ok}};
    CHECK(ordered(s)==ready);
    CHECK(s.post(603,{UINT64_MAX},{UINT64_MAX})==Status::ok&&s.post(604,{UINT64_MAX},{UINT64_MAX})==Status::ok);
    s.owner.stop();auto expected=ready;
    for(auto token:{600U,603U,604U})expected.emplace_back(token,Status::cancelled);
    CHECK(ordered(s)==expected);CHECK(s.bad_thread==0);return true;
}
bool timer_bounds() {
    virtual_clock=true;nanoseconds=1000000000000;
    State s;CHECK(s.start());CHECK(s.post(22)==Status::ok&&wait_command(s,22));
    CHECK(s.bounds[0]==Status::invalid_argument&&s.bounds[1]==Status::invalid_argument&&s.bounds[2]==Status::ok);
    CHECK(s.post(3)==Status::ok&&wait_command(s,3));
    s.advance_sleep=true;CHECK(s.post(100)==Status::ok);
    CHECK(wait_command(s,4));CHECK(s.timer_fired==1&&s.seen[700]==0);
    s.owner.stop();virtual_clock=false;CHECK(s.bad_thread==0);return true;
}
bool routing() {
    State s;CHECK(s.start());FlowId id;
    Owner second;
    CHECK(second.start(s.config,{State::transmit,&s,State::command})==Status::exhausted);
    CHECK(s.owner.permit(FlowKind::datagram,{s.local,40000},{s.remote,53},id)==Status::denied);
    CHECK(s.owner.send_ip(own(ip(false)))==Status::denied);
    CHECK(s.post(1)==Status::ok&&wait_command(s,1));CHECK(s.failures==0&&s.transmits==1);
    s.gate_open=false;CHECK(s.post(2)==Status::ok&&wait_command(s,2));
    CHECK(s.gate_rejects==1&&s.owner.packet_occupancy(true)==1);
    s.gate_open=true;CHECK(s.owner.receive(own(ip(true)))==Status::ok);
    CHECK(s.await([&]{return s.input_calls.load()>=1&&s.releases.load()>=3;}));
    s.fail_input=true;CHECK(s.owner.receive(own(ip(true)))==Status::ok);
    CHECK(s.await([&]{return s.input_calls.load()>=2;}));
    s.fail_allocate=true;CHECK(s.owner.receive(own(ip(true)))==Status::ok);
    CHECK(s.await([&]{return s.owner.stats().input_drops>=2;}));
    s.owner.stop();CHECK(s.allocations==s.releases&&s.bad_thread==0&&s.failures==0);
    CHECK(s.owner.stats().input>=1);return true;
}
bool timers() {
    virtual_clock=true;nanoseconds=(std::uint64_t{UINT32_MAX}-10)*1000000;
    State s;CHECK(s.start());CHECK(s.post(3)==Status::ok&&wait_command(s,3));
    const auto initial=s.owner.stats().waits;
    CHECK(s.post(110,{nanoseconds.load()+50000000},{nanoseconds.load()+40000000})==Status::ok);
    nanoseconds.fetch_add(20000000);CHECK(s.post(111)==Status::ok&&wait_command(s,111));
    CHECK(s.timer_fired==0);
    nanoseconds.fetch_add(6000000);CHECK(s.post(112)==Status::ok&&wait_command(s,112));
    CHECK(s.await([&]{return s.timer_fired.load()==1;}));
    nanoseconds.fetch_add(15000000);CHECK(s.post(113)==Status::ok&&wait_command(s,113));
    CHECK(wait_command(s,110)&&s.outcomes[110]==Status::timed_out);
    CHECK(s.owner.stats().waits>=initial&&s.owner.stats().expired==1);
    s.owner.stop();CHECK(s.bad_thread==0);virtual_clock=false;return true;
}
bool producers() {
    State s;CHECK(s.start());CHECK(s.post(3)==Status::ok&&wait_command(s,3));
    std::array<std::thread,4> producers;
    std::atomic<unsigned> admitted{};
    for(unsigned n=0;n<4;++n)producers[n]=std::thread([&,n]{for(unsigned i=0;i<100;++i){
        Bytes bytes(40,std::byte{0x71});
        if(s.post(200+n*100+i,{}, {UINT64_MAX},own(bytes))==Status::ok)++admitted;
    }});
    for(auto& thread:producers)thread.join();
    CHECK(s.await([&]{return s.payload_seen.load()==admitted.load();}));
    CHECK(s.await([&]{return s.timer_fired.load()==1;}));
    CHECK(s.owner.stats().peak_queued<=256&&s.owner.stats().peak_bytes<=1024*1024);
    s.owner.stop();CHECK(s.bad_thread==0&&s.failures==0);return true;
}
bool bounds() {
    State s;s.config.queue_packet_limit=2;s.config.queue_byte_limit=600;
    CHECK(s.start());CHECK(s.post(5)==Status::ok&&s.command_gate.await());
    Bytes payload(400,std::byte{0x71});
    CHECK(s.post(100,{}, {UINT64_MAX},own(payload))==Status::ok);
    std::fill(payload.begin(),payload.end(),std::byte{});
    CHECK(s.post(101,{}, {UINT64_MAX},own(payload))==Status::exhausted);
    CHECK(s.post(102)==Status::ok&&s.post(103)==Status::exhausted);
    CHECK(s.owner.stats().queued==2&&s.owner.stats().bytes==400);
    s.command_gate.release();CHECK(wait_command(s,102)&&wait_command(s,100));
    CHECK(s.payload_seen==1&&s.owner.stats().peak_queued==2&&s.owner.stats().peak_bytes==400);
    s.owner.stop();CHECK(s.bad_thread==0);return true;
}
bool fairness() {
    virtual_clock=true;nanoseconds=1000000000000;
    State s;CHECK(s.start());CHECK(s.post(1)==Status::ok&&wait_command(s,1));
    CHECK(s.post(3)==Status::ok&&wait_command(s,3));
    CHECK(s.post(5)==Status::ok&&s.command_gate.await());
    CHECK(s.owner.receive(own(ip(true)))==Status::ok);
    for(unsigned i=0;i<256;++i)CHECK(s.post(100)==Status::ok);
    struct Load {
        State& state;std::atomic<bool> run{true};std::thread commands,packets;
        explicit Load(State& s):state(s),commands([&]{while(run)(void)state.post(100);}),
            packets([&]{const auto bytes=ip(true);while(run)(void)state.owner.receive(own(bytes));}){}
        ~Load(){run=false;commands.join();packets.join();}
    };
    s.load_active=true;
    {Load load(s);nanoseconds.fetch_add(25000000);s.command_gate.release();CHECK(wait_command(s,4));
        std::printf("timer under load %u, commands at observation %llu\n",s.timer_under_load.load(),
            static_cast<unsigned long long>(s.owner.stats().commands));
        CHECK(s.timer_under_load==1);
        CHECK(s.await([&]{return s.owner.stats().commands>=32&&s.owner.stats().input>0;}));
        std::printf("fair load: commands %llu, input %llu, timer %u, contentions %llu\n",
            static_cast<unsigned long long>(s.owner.stats().commands),
            static_cast<unsigned long long>(s.owner.stats().input),s.timer_under_load.load(),
            static_cast<unsigned long long>(s.owner.stats().rx_contentions));}
    s.load_active=false;s.owner.stop();virtual_clock=false;
    CHECK(s.bad_thread==0&&s.allocations==s.releases);return true;
}
bool clock_failure() {
    State s;fail_clock=0;
    CHECK(s.owner.start(s.config,{State::transmit,&s,State::command})==Status::system_error);
    fail_clock=-1;CHECK(s.start());
    CHECK(s.await([&]{return s.polls.load()>0;}));
    fail_clock=0;CHECK(s.post(100)==Status::ok);
    CHECK(wait_command(s,100));s.owner.stop();
    CHECK(s.owner.status()==Status::system_error&&s.outcomes[100]==Status::cancelled);
    CHECK(s.bad_thread==0);return true;
}
bool contention() {
    for(bool tx:{false,true}){
        State s;CHECK(s.start());CHECK(s.post(1)==Status::ok&&wait_command(s,1));
        CHECK(s.failures==0&&s.transmits==1&&s.owner.packet_occupancy(true)==1);
        CHECK(s.post(5)==Status::ok&&s.command_gate.await());
        CHECK(s.owner.receive(own(ip(true)))==Status::ok);
        std::array<std::uint8_t,608> data{};
        Actor holder(s,[&]{hold_queue=true;if(tx)(void)owner_tun_read(s.owner.packet_ops(),data.data(),608,16);
            else(void)s.owner.packet_occupancy(false);});
        CHECK(s.queue_gate.await());s.command_gate.release();
        CHECK(s.await([&]{return s.owner.stats().rx_contentions>0&&s.polls.load()>0;}));
        const auto loops=s.owner.stats().loops;
        {std::unique_lock lock(s.mutex);s.cv.wait_for(lock,std::chrono::milliseconds(20));}
        CHECK(s.owner.stats().loops<=loops+1); // no contention retry spin
        CHECK(holder.join()); // no packet/command notification supplied by the test
        CHECK(s.await([&]{return s.input_calls.load()==1;}));
        CHECK(!s.queue_gate.expired&&s.bad_thread==0);
        s.owner.stop();CHECK(s.allocations==s.releases);
    }
    State idle_state;CHECK(idle_state.start());
    Actor holder(idle_state,[&]{hold_queue=true;(void)idle_state.owner.packet_occupancy(false);});
    CHECK(idle_state.queue_gate.await());const auto before=idle_state.polls.load();
    CHECK(idle_state.post(100)==Status::ok&&wait_command(idle_state,100));
    CHECK(idle_state.await([&]{return idle_state.polls.load()>before;}));
    const auto loops=idle_state.owner.stats().loops;CHECK(holder.join());
    {std::unique_lock lock(idle_state.mutex);idle_state.cv.wait_for(lock,std::chrono::milliseconds(20));}
    CHECK(idle_state.owner.stats().loops==loops&&idle_state.owner.stats().rx_contentions==0);
    return true;
}
bool restart() {
    virtual_clock=true;nanoseconds=1000000000000;
    State s;
    for(unsigned cycle=0;cycle<20;++cycle){
        {std::lock_guard lock(s.mutex);s.thread={};}
        CHECK(s.start());CHECK(s.post(8)==Status::ok&&wait_command(s,8));s.seen[8]=0;
        CHECK(s.post(600+cycle,{UINT64_MAX},{UINT64_MAX})==Status::ok);
        s.owner.stop();CHECK(s.outcomes[600+cycle]==Status::cancelled);
        CHECK(s.seen[500]==0&&s.owner.status()==Status::ok);
        nanoseconds.fetch_add(200000000000); // past the removed timer before restart
    }
    virtual_clock=false;return s.bad_thread==0;
}
bool failure() {
    for(auto token:{6U,7U}){
        State s;CHECK(s.start());CHECK(s.post(token)==Status::ok);
        CHECK(wait_command(s,6));
        s.owner.stop();CHECK(s.owner.status()==Status::exhausted&&s.bad_thread==0);
    }
    return true;
}
}
#if defined(WGC_WINDOWS_CONTRACT_TEST)
extern "C" int contract_native_clock(std::uint64_t* out) noexcept {
    if(Owner::on_stack_thread()&&fail_clock.load()>=0&&fail_clock.fetch_sub(1)==0)return -1;
    if(virtual_clock){*out=nanoseconds.load();return 1;}
    return 0;
}
extern "C" int contract_native_wait() noexcept {
    if(active&&Owner::on_stack_thread()){
        ++active->polls;active->changed();if(active->hold_poll.exchange(false))active->poll_gate.hold();
    }
    return 0;
}
extern "C" void contract_native_lock_before() noexcept {}
extern "C" void contract_native_lock_after() noexcept {
    if(hold_queue){hold_queue=false;active->queue_gate.hold();}
}
#else
extern "C" int __real_clock_gettime(clockid_t,timespec*);
extern "C" int __wrap_clock_gettime(clockid_t id,timespec* out){
    if(id==CLOCK_MONOTONIC&&Owner::on_stack_thread()&&fail_clock.load()>=0&&fail_clock.fetch_sub(1)==0){errno=EIO;return -1;}
    if(virtual_clock&&id==CLOCK_MONOTONIC){const auto n=nanoseconds.load();out->tv_sec=static_cast<time_t>(n/1000000000);out->tv_nsec=static_cast<long>(n%1000000000);return 0;}
    return __real_clock_gettime(id,out);
}
extern "C" int __real_poll(void*,unsigned long,int);
extern "C" int __wrap_poll(void* fds,unsigned long count,int timeout){
    if(active&&Owner::on_stack_thread()){
        ++active->polls;active->changed();if(active->hold_poll.exchange(false))active->poll_gate.hold();
    }
    return __real_poll(fds,count,timeout);
}
extern "C" Status __real__ZN3wgc8platform5Mutex4lockEv(platform::Mutex*);
extern "C" Status __wrap__ZN3wgc8platform5Mutex4lockEv(platform::Mutex* mutex){
    const auto status=__real__ZN3wgc8platform5Mutex4lockEv(mutex);
    if(hold_queue&&status==Status::ok){hold_queue=false;active->queue_gate.hold();}
    return status;
}
#endif
#define WRAP_RET(type,name,args,call) \
extern "C" type __real_wgc_private_##name args; \
extern "C" type __wrap_wgc_private_##name args {trace();return __real_wgc_private_##name call;}
#define WRAP_VOID(name,args,call) \
extern "C" void __real_wgc_private_##name args; \
extern "C" void __wrap_wgc_private_##name args {trace();__real_wgc_private_##name call;}
WRAP_VOID(lwip_init,(void),())
WRAP_VOID(sys_restart_timeouts,(void),())
WRAP_VOID(sys_check_timeouts,(void),())
extern "C" u32_t __real_wgc_private_sys_timeouts_sleeptime(void);
extern "C" u32_t __wrap_wgc_private_sys_timeouts_sleeptime(void){
    trace();const auto result=__real_wgc_private_sys_timeouts_sleeptime();
    if(active->advance_sleep.exchange(false))nanoseconds.fetch_add(30000000);
    return result;
}
WRAP_VOID(sys_timeout,(u32_t value,sys_timeout_handler handler,void* ctx),(value,handler,ctx))
WRAP_VOID(sys_untimeout,(sys_timeout_handler handler,void* ctx),(handler,ctx))
WRAP_RET(netif*,netif_add,(netif* n,const ip4_addr_t* a,const ip4_addr_t* m,const ip4_addr_t* g,void* s,netif_init_fn init,netif_input_fn input),(n,a,m,g,s,init,input))
WRAP_VOID(netif_set_default,(netif* n),(n))
WRAP_VOID(netif_set_up,(netif* n),(n))
WRAP_VOID(netif_set_down,(netif* n),(n))
WRAP_VOID(netif_set_link_up,(netif* n),(n))
WRAP_VOID(netif_set_link_down,(netif* n),(n))
WRAP_VOID(netif_remove,(netif* n),(n))
WRAP_RET(netif*,ip4_route,(const ip4_addr_t* a),(a))
WRAP_RET(err_t,ip4_output_if,(pbuf* p,const ip4_addr_t* s,const ip4_addr_t* d,u8_t ttl,u8_t tos,u8_t proto,netif* n),(p,s,d,ttl,tos,proto,n))
WRAP_RET(err_t,pbuf_take,(pbuf* p,const void* bytes,u16_t length),(p,bytes,length))
extern "C" u16_t __real_wgc_private_pbuf_copy_partial(const pbuf*,void*,u16_t,u16_t);
extern "C" u16_t __wrap_wgc_private_pbuf_copy_partial(const pbuf* p,void* bytes,u16_t length,u16_t offset){
    trace();const auto result=__real_wgc_private_pbuf_copy_partial(p,bytes,length,offset);
    const auto index=active->fail_copy.exchange(-1);if(index>=0)fail_new=index;
    return result;
}
WRAP_RET(u8_t,pbuf_free,(pbuf* p),(p))
extern "C" pbuf* __real_wgc_private_pbuf_alloc(pbuf_layer,u16_t,pbuf_type);
extern "C" pbuf* __wrap_wgc_private_pbuf_alloc(pbuf_layer layer,u16_t length,pbuf_type type){
    trace();if(active->fail_allocate.exchange(false)){active->changed();return nullptr;}
    if(!active->custom)return __real_wgc_private_pbuf_alloc(layer,length,type);
    for(auto& buffer:active->custom_buffers)if(!buffer.used){
        buffer.used=true;buffer.state=active;buffer.header.custom_free_function=State::free_custom;
        ++active->allocations;
        return pbuf_alloced_custom(layer,length,PBUF_REF,&buffer.header,buffer.data.data(),static_cast<u16_t>(buffer.data.size()));
    }
    ++active->failures;return nullptr;
}
extern "C" err_t __real_wgc_private_ip_input(pbuf*,netif*);
extern "C" err_t __wrap_wgc_private_ip_input(pbuf* packet,netif* device){
    trace();++active->input_calls;
    if(device->flags&(NETIF_FLAG_ETHARP|NETIF_FLAG_ETHERNET|NETIF_FLAG_BROADCAST))++active->failures;
    const auto result=active->fail_input.exchange(false)?static_cast<err_t>(ERR_MEM):__real_wgc_private_ip_input(packet,device);
    active->changed();return static_cast<err_t>(result);
}
bool allocation_fault(){return Owner::on_stack_thread()&&fail_new.load()>=0&&fail_new.fetch_sub(1)==0;}
#if defined(WGC_WINDOWS_CONTRACT_TEST)
void* operator new(std::size_t size){
    if(allocation_fault())throw std::bad_alloc{};
    if(void* result=std::malloc(size?size:1))return result;
    throw std::bad_alloc{};
}
void* operator new[](std::size_t size){return ::operator new(size);}
void operator delete(void* pointer) noexcept {std::free(pointer);}
void operator delete[](void* pointer) noexcept {std::free(pointer);}
void operator delete(void* pointer,std::size_t) noexcept {std::free(pointer);}
void operator delete[](void* pointer,std::size_t) noexcept {std::free(pointer);}
#else
extern "C" void* __real__Znwm(std::size_t);
extern "C" void* __real__Znam(std::size_t);
extern "C" void* __wrap__Znwm(std::size_t size){if(allocation_fault())throw std::bad_alloc{};return __real__Znwm(size);}
extern "C" void* __wrap__Znam(std::size_t size){if(allocation_fault())throw std::bad_alloc{};return __real__Znam(size);}
#endif
int main(int argc,char** argv){
    if(argc!=2)return 2;
    bool ok=false;
    if(std::strcmp(argv[1],"idle")==0)ok=idle();
    else if(std::strcmp(argv[1],"routing")==0)ok=routing();
    else if(std::strcmp(argv[1],"timers")==0)ok=timers();
    else if(std::strcmp(argv[1],"producers")==0)ok=producers();
    else if(std::strcmp(argv[1],"contention")==0)ok=contention();
    else if(std::strcmp(argv[1],"restart")==0)ok=restart();
    else if(std::strcmp(argv[1],"failure")==0)ok=failure();
    else if(std::strcmp(argv[1],"bounds")==0)ok=bounds();
    else if(std::strcmp(argv[1],"fairness")==0)ok=fairness();
    else if(std::strcmp(argv[1],"clock-failure")==0)ok=clock_failure();
    else if(std::strcmp(argv[1],"admission")==0)ok=admission();
    else if(std::strcmp(argv[1],"ordering")==0)ok=ordering();
    else if(std::strcmp(argv[1],"timer-bounds")==0)ok=timer_bounds();
    else return 2;
    std::printf("owner %s: %u assertions, network attempts %zu\n",argv[1],checks,network_attempts());
    std::printf("RESULT portable-owner case=%s passed=%u failed=%u skipped=0 assertions=%u\n",
        argv[1],ok&&network_attempts()==0?1U:0U,ok&&network_attempts()==0?0U:1U,checks);
    return ok&&network_attempts()==0?0:1;
}
