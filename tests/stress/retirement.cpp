// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "profile.h"
#include "internal/api_handles.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/udp.h"
}
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <memory>
#include <new>
#include <poll.h>
#include <stdexcept>
#include <thread>
#include <sys/syscall.h>
#include <unistd.h>
namespace { std::atomic<std::size_t> live{}; std::atomic<long> owner{}; std::atomic<int> arm{}, observed_timeout{}; std::atomic<unsigned> owner_polls{}; }
// Test-only schedule control: retain the last external reference through the
// owner's detach pass, then drop it as the unmodified timed poll begins.
// Neither wrapper changes a timeout or the archive's lifecycle behavior.
void* operator new(std::size_t n) { if(auto* p=std::malloc(n?n:1)){++live;return p;}throw std::bad_alloc(); }
void* operator new[](std::size_t n){return ::operator new(n);}
void operator delete(void* p) noexcept {if(p){--live;std::free(p);}}
void operator delete[](void* p) noexcept {::operator delete(p);}
void operator delete(void* p,std::size_t) noexcept {::operator delete(p);}
void operator delete[](void* p,std::size_t) noexcept {::operator delete(p);}
void* operator new(std::size_t n,const std::nothrow_t&) noexcept {try{return ::operator new(n);}catch(...){return nullptr;}}
void* operator new[](std::size_t n,const std::nothrow_t& t) noexcept {return ::operator new(n,t);}
void operator delete(void* p,const std::nothrow_t&) noexcept {::operator delete(p);}
void operator delete[](void* p,const std::nothrow_t&) noexcept {::operator delete(p);}
extern "C" int __real_poll(pollfd*,nfds_t,int);
extern "C" int __wrap_poll(pollfd* f,nfds_t n,int timeout){
    if(::syscall(SYS_gettid)==owner.load()){
        ++owner_polls;
        int expected=1;
        if(timeout>=150 && arm.compare_exchange_strong(expected,2)){
            observed_timeout=timeout;
            while(arm.load()==2)std::this_thread::yield();
        }
    }
    return __real_poll(f,n,timeout);
}
extern "C" void __real_wgc_private_udp_recv(udp_pcb*,udp_recv_fn,void*);
extern "C" void __wrap_wgc_private_udp_recv(udp_pcb* p,udp_recv_fn fn,void* arg){owner=::syscall(SYS_gettid);__real_wgc_private_udp_recv(p,fn,arg);}
namespace {
using namespace std::chrono_literals;
void require(bool v,const char* s){if(!v)throw std::runtime_error(s);}
template<class P>void until(P p,const char* s){auto end=std::chrono::steady_clock::now()+3s;while(!p()){require(std::chrono::steady_clock::now()<end,s);std::this_thread::sleep_for(1ms);}}
std::size_t entries(const char* p){std::size_t n=0;for(const auto& e:std::filesystem::directory_iterator(p)){(void)e;++n;}return n;}
struct Snapshot{std::size_t allocations,handles,threads;};
Snapshot snapshot(){auto f=entries("/proc/self/fd"),t=entries("/proc/self/task");return {live.load(),f,t};}
bool equal(Snapshot a,Snapshot b){return a.allocations==b.allocations&&a.handles==b.handles&&a.threads==b.threads;}
void show(const char* phase,unsigned number,Snapshot s,Snapshot b){std::printf("RETIREMENT={\"phase\":\"%s\",\"case\":%u,\"allocationDelta\":%lld,\"handleDelta\":%lld,\"threads\":%zu,\"ownerPollTimeoutMs\":%d,\"ownerPolls\":%u}\n",phase,number,(long long)s.allocations-(long long)b.allocations,(long long)s.handles-(long long)b.handles,s.threads,observed_timeout.load(),owner_polls.load());std::fflush(stdout);}
}
int main(){
    example_profile profile{};
    struct Wipe{example_profile& p;~Wipe(){example_wipe(&p,sizeof(p));}}wipe{profile};
    try{
        require(example_load(&profile,0),"synthetic profile");
        wgc_tunnel* raw{};require(wgc_open(&profile.config,&raw)==WGC_OK,"open");
        std::unique_ptr<wgc_tunnel,decltype(&wgc_release)> tunnel(raw,wgc_release);
        auto endpoint=profile.resolver;endpoint.port=7007;
        wgc_stream* stream{};require(wgc_dial(raw,&endpoint,3000000000,&stream)==WGC_OK,"TCP warmup");
        std::unique_ptr<wgc_stream,decltype(&wgc_stream_release)> tcp(stream,wgc_stream_release);
        char byte='x';std::size_t count{};
        require(wgc_write(stream,&byte,1,&count,3000000000)==WGC_OK&&count==1,"warm write");
        require(wgc_read(stream,&byte,1,&count,3000000000)==WGC_OK&&count==1,"warm read");
        std::this_thread::sleep_for(500ms);std::puts("RETIREMENT_BEGIN");
        const auto baseline=snapshot();endpoint.port=7010;
        for(unsigned number=0;number<9;++number){
            wgc_datagram* value{};require(wgc_udp_open(raw,&endpoint,&value)==WGC_OK,"UDP open");
            const unsigned char request[5]={1,0,0,0,0};
            require(wgc_udp_send(value,request,5,3000000000)==WGC_OK,"control send");
            for(unsigned char expected:{0,1,1,3,2,255}){unsigned char response{};wgc_endpoint source{};require(wgc_udp_recv(value,&response,1,&count,&source,3000000000)==WGC_OK&&count==1&&response==expected,"control receive");}
            auto retained=value->flow;
            require(wgc_udp_cancel(value)==WGC_OK,"cancel");
            until([&]{return retained->stats().retired;},"detached on owner");
            wgc_udp_release(value);
            arm=1;until([]{return arm.load()==2;},"observed owner poll>=150ms");
            require(observed_timeout.load()<=250,"active TCP owner cadence <=250ms");
            if(number<8){
                retained.reset();arm=3;
                std::this_thread::sleep_for(100ms);auto early=snapshot();show("100ms",number,early,baseline);
                require(!equal(early,baseline),"forced early checkpoint must expose retained owner slot");
                std::this_thread::sleep_for(400ms);auto settled=snapshot();show("500ms",number,settled,baseline);
                require(equal(settled,baseline),"fixed500ms must return exact allocations/descriptors/threads");
            }else{
                arm=3;std::this_thread::sleep_for(500ms);auto held=snapshot();show("negative-held500ms",number,held,baseline);
                require(!equal(held,baseline),"retained-reference negative control must fail exact resource gate");
                retained.reset();std::this_thread::sleep_for(500ms);auto settled=snapshot();show("negative-released500ms",number,settled,baseline);
                require(equal(settled,baseline),"negative control cleanup");
            }
            arm=0;
        }
        tcp.reset();require(wgc_close(raw)==WGC_OK,"close");
        std::puts("PASS retirement-100ms-race-500ms-exact-and-held-reference-negative");return 0;
    }catch(const std::exception& e){arm=3;std::fprintf(stderr,"FAIL %s\n",e.what());return 1;}
}
