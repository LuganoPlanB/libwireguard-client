// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "thread_observer.hpp"
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <sys/syscall.h>
#include <unistd.h>

extern "C" int __real_pthread_create(pthread_t*, const pthread_attr_t*, void*(*)(void*), void*);
extern "C" int __real_pthread_join(pthread_t, void**);
namespace thread_observer {
namespace {
struct Record {
    pthread_t handle{};
    void* (*entry)(void*){};
    void* context{};
    std::uint64_t generation{};
    bool active{}, published{}, joining{};
    std::atomic<long> tid{};
    std::atomic<bool> returned{};
};
std::mutex mutex;
std::array<Record,256> records;
Counts total;
std::uint64_t next_generation{};
void* entry(void* context) {
    auto& record=*static_cast<Record*>(context);
    record.tid.store(::syscall(SYS_gettid));
    void* result=record.entry(record.context);
    record.returned.store(true);
    return result;
}
std::size_t tasks() {
    std::size_t count{};
    for (const auto& item:std::filesystem::directory_iterator("/proc/self/task")) { (void)item; ++count; }
    return count;
}
bool joined_locked() noexcept {
    return total.created==total.joined && !total.active && !total.join_errors && !total.unknown_joins;
}
void diagnose(const char* stage, std::size_t observed, std::size_t expected) {
    const auto value=counts();
    std::fprintf(stderr,"proc_lag stage=%s tasks=%zu/%zu created=%llu joined=%llu join_errors=%llu active=%llu\n",
        stage,observed,expected,static_cast<unsigned long long>(value.created),static_cast<unsigned long long>(value.joined),
        static_cast<unsigned long long>(value.join_errors),static_cast<unsigned long long>(value.active));
    for (const auto& item:std::filesystem::directory_iterator("/proc/self/task")) {
        std::ifstream comm(item.path()/"comm"); std::string name; std::getline(comm,name);
        const auto tid=std::stol(item.path().filename().string());
        std::lock_guard lock(mutex);
        const Record* found{};
        for (const auto& record:records) if(record.tid.load()==tid) found=&record;
        std::fprintf(stderr,"proc_entry tid=%ld name=%s tracked=%u generation=%llu returned=%u joined=%u\n",
            tid,name.c_str(),found?1U:0U,static_cast<unsigned long long>(found?found->generation:0),
            found&&found->returned.load()?1U:0U,found&&!found->active?1U:0U);
    }
}
}
int rejected_create(int error) noexcept { std::lock_guard lock(mutex); ++total.failed_creates; return error; }
int create(pthread_t* handle,const pthread_attr_t* attr,void*(*function)(void*),void* context) noexcept {
    Record* selected{};
    {
        std::lock_guard lock(mutex);
        for(auto& record:records) if(!record.active) {
            selected=&record; record.active=true; record.published=false; record.joining=false;
            record.entry=function; record.context=context; record.generation=++next_generation;
            record.tid.store(0); record.returned.store(false); ++total.active; break;
        }
        if(!selected) { ++total.unknown_joins; ++total.failed_creates; return EAGAIN; }
    }
    const int result=__real_pthread_create(handle,attr,entry,selected);
    {
        std::lock_guard lock(mutex);
        if(result) { selected->active=false; --total.active; ++total.failed_creates; }
        else { selected->handle=*handle; selected->published=true; ++total.created; }
    }
    return result;
}
int join(pthread_t handle,void** result) noexcept {
    Record* selected{};
    {
        std::lock_guard lock(mutex);
        for(auto& record:records) if(record.active&&record.published&&!record.joining&&pthread_equal(record.handle,handle)) {
            selected=&record; record.joining=true; break;
        }
        if(!selected) ++total.unknown_joins;
    }
    const int status=__real_pthread_join(handle,result);
    {
        std::lock_guard lock(mutex);
        if(status) { ++total.join_errors; if(selected) selected->joining=false; }
        else if(selected) {
            if(!selected->returned.load()) ++total.join_errors;
            ++total.joined; --total.active; selected->active=false;
        }
    }
    return status;
}
Counts counts() noexcept { std::lock_guard lock(mutex); return total; }
bool all_joined() noexcept { std::lock_guard lock(mutex); return joined_locked(); }
bool proc_baseline(std::size_t expected,const char* stage) {
    const auto receipt=counts();
    if(!all_joined()) {
        std::fprintf(stderr,"join_guard_rejected stage=%s created=%llu joined=%llu active=%llu errors=%llu unknown=%llu\n",stage,
            static_cast<unsigned long long>(receipt.created),static_cast<unsigned long long>(receipt.joined),
            static_cast<unsigned long long>(receipt.active),static_cast<unsigned long long>(receipt.join_errors),
            static_cast<unsigned long long>(receipt.unknown_joins));
        return false;
    }
    const auto observed=tasks();
    if(observed==expected) return true;
    const auto start=std::chrono::steady_clock::now();
    diagnose(stage,observed,expected);
    const auto deadline=start+std::chrono::seconds(2);
    do {
        const auto current=counts();
        if(!all_joined()||current.created!=receipt.created||current.joined!=receipt.joined) return false;
        if(tasks()==expected) {
            const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-start).count();
            std::fprintf(stderr,"proc_lag_settled stage=%s elapsed_us=%lld created=%llu joined=%llu\n",stage,
                static_cast<long long>(elapsed),static_cast<unsigned long long>(current.created),static_cast<unsigned long long>(current.joined));
            return true;
        }
        std::this_thread::sleep_for(std::chrono::microseconds(100));
    } while(std::chrono::steady_clock::now()<deadline);
    diagnose(stage,tasks(),expected);
    return false;
}
bool missing_join_control() {
    struct Context { std::atomic<bool> entered{}, release{}, returned{}; } context;
    const auto baseline=tasks();
    pthread_t thread{};
    if(create(&thread,nullptr,[](void* pointer)->void* {
        auto& self=*static_cast<Context*>(pointer); self.entered=true;
        while(!self.release.load()) std::this_thread::yield();
        self.returned=true; return nullptr;
    },&context)) return false;
    struct Cleanup {
        Context& context; pthread_t handle; bool joined{};
        ~Cleanup() { context.release=true; if(!joined) (void)join(handle,nullptr); }
    } cleanup{context,thread};
    const auto deadline=std::chrono::steady_clock::now()+std::chrono::seconds(2);
    while(!context.entered&&std::chrono::steady_clock::now()<deadline) std::this_thread::yield();
    if(!context.entered||proc_baseline(baseline,"missing-live-join")) return false;
    context.release=true;
    const auto returned=[&] {
        std::lock_guard lock(mutex);
        for(const auto& record:records)
            if(record.active&&record.published&&pthread_equal(record.handle,thread)) return record.returned.load();
        return false;
    };
    while(!returned()&&std::chrono::steady_clock::now()<deadline) std::this_thread::yield();
    if(!context.returned||!returned()) return false;
    std::puts("worker_return_observed_before_missing_join_check=1");
    if(proc_baseline(baseline,"missing-returned-join")) return false;
    if(join(thread,nullptr)) return false;
    cleanup.joined=true;
    const bool settled=proc_baseline(baseline,"joined-control");
    if(settled) std::puts("missing_live_join_rejected=1 missing_returned_join_rejected=1 actual_join_restores_guard=1");
    return settled;
}
}
extern "C" int __wrap_pthread_join(pthread_t thread,void** result) { return thread_observer::join(thread,result); }
