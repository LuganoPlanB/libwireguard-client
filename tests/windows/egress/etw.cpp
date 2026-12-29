// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <winsock2.h>
#include <ws2tcpip.h>
#include "etw.hpp"
#include <evntrace.h>
#include <evntcons.h>
#include <tdh.h>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <cwchar>
#include <cstdint>
#include <climits>
#include <mutex>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {
void checked(ULONG status, const char* operation) {
    if (status != ERROR_SUCCESS) throw std::runtime_error(std::string(operation)+" status="+std::to_string(status));
}
std::string identifier(const wchar_t* text, std::size_t maximum) {
    std::string out;
    for (std::size_t i=0;i<maximum && text[i];++i) {
        const auto c=text[i];
        out += (c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9') ? static_cast<char>(c) : '_';
    }
    return out.empty() ? "unnamed" : out;
}
}
struct OwnedEtw::Impl {
    struct Provider { const wchar_t* name; const char* label; GUID guid{}; bool enabled{}; };
    std::array<Provider,3> providers{{
        {L"Microsoft-Windows-Winsock-Sockets","sockets",{0xbde46aea,0x2357,0x51fe,{0x73,0x67,0xd5,0x29,0x6f,0x53,0x0b,0xd1}}},
        {L"Microsoft-Windows-Winsock-NameResolution","name_resolution",{0x55404e71,0x4db9,0x4deb,{0xa5,0xf5,0x8f,0x86,0xe4,0x6d,0xde,0x56}}},
        {L"Microsoft-Windows-DNS-Client","dns_client",{0x1c95126e,0x7eea,0x49a9,{0xa3,0xfe,0xa3,0x78,0xb0,0x3d,0xdb,0x4d}}}}};
    struct Observation {
        unsigned provider{}; DWORD pid{}; USHORT id{}; UCHAR version{},opcode{}; USHORT bytes{}; LONGLONG time{}; std::string schema;
        std::string kind{"metadata"},address{"none"};std::uint64_t socket{},status{},family{},type{},protocol{},port{},provider_socket{};
        DWORD tid{};
    };
    TRACEHANDLE session{}, consumer{INVALID_PROCESSTRACE_HANDLE};
    std::wstring name;
    std::vector<unsigned char> storage;
    EVENT_TRACE_LOGFILEW log{};
    std::thread worker;
    std::atomic<ULONG> process_status{ERROR_IO_PENDING};
    std::atomic<bool> bad{false};
    std::mutex mutex;
    std::vector<DWORD> known;
    std::vector<Observation> observations;
    unsigned updates{};
    unsigned ordinal{};
    std::string failure{"none"};
    void stage(const char* step, std::chrono::steady_clock::time_point began) const {
        LARGE_INTEGER tick{};
        if (!QueryPerformanceCounter(&tick)) throw std::runtime_error("ETW phase timestamp");
        const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-began).count();
        std::printf("ETW_STAGE session=%u step=%s elapsedUs=%lld qpc=%lld\n",ordinal,step,
            static_cast<long long>(elapsed),static_cast<long long>(tick.QuadPart));std::fflush(stdout);
    }
    EVENT_TRACE_PROPERTIES* properties() { return reinterpret_cast<EVENT_TRACE_PROPERTIES*>(storage.data()); }
    static std::vector<unsigned char> property(EVENT_RECORD* record,const wchar_t* name) {
        PROPERTY_DATA_DESCRIPTOR field{};field.PropertyName=reinterpret_cast<ULONGLONG>(name);field.ArrayIndex=ULONG_MAX;
        ULONG size{};checked(TdhGetPropertySize(record,0,nullptr,1,&field,&size),"scoped event property size");
        if (size>128) throw std::runtime_error("scoped event property bound");
        std::vector<unsigned char> value(size);checked(TdhGetProperty(record,0,nullptr,1,&field,size,value.data()),"scoped event property");return value;
    }
    static std::uint64_t scalar(EVENT_RECORD* record,const wchar_t* name,std::size_t size) {
        const auto value=property(record,name);if(value.size()!=size)throw std::runtime_error("event scalar layout drift");
        std::uint64_t result{};std::memcpy(&result,value.data(),size);return result;
    }
    static void decode(EVENT_RECORD* record,Observation& out) {
        if(out.provider==1) {if(out.id!=1013&&out.id!=1014)out.kind="resolver_activity";return;}
        if(out.provider==2) {out.kind="resolver_activity";return;}
        if(out.version!=0)throw std::runtime_error("socket event version drift");
        if(out.id!=2&&out.id!=4&&out.id!=10)return;
        out.status=scalar(record,L"ErrorCode",4);out.socket=scalar(record,L"Socket",8);
        if(out.id==2) {
            out.kind="create";const auto family=scalar(record,L"AddressFamily",4);out.family=family==AF_INET?4:family==AF_INET6?6:family;out.type=scalar(record,L"SocketType",4);out.protocol=scalar(record,L"Protocol",4);
            if(scalar(record,L"ProcessId",4)!=out.pid)throw std::runtime_error("event process attribution mismatch");return;
        }
        if(out.id==4){out.kind="close";out.provider_socket=scalar(record,L"IsProviderSocket",4);return;}
        out.kind="connect";
        const auto size=scalar(record,L"AddressLength",4);const auto value=property(record,L"Address");
        if(size!=value.size()||(size!=sizeof(sockaddr_in)&&size!=sizeof(sockaddr_in6)))throw std::runtime_error("event address layout drift");
        std::uint16_t family{};std::memcpy(&family,value.data(),2);
        std::array<char,64> text{};
        if(family==AF_INET&&size==sizeof(sockaddr_in)) {
            sockaddr_in address{};std::memcpy(&address,value.data(),sizeof(address));out.family=4;out.port=ntohs(address.sin_port);
            if(!InetNtopA(AF_INET,&address.sin_addr,text.data(),static_cast<DWORD>(text.size())))throw std::runtime_error("numeric event IPv4");
        }else if(family==AF_INET6&&size==sizeof(sockaddr_in6)) {
            sockaddr_in6 address{};std::memcpy(&address,value.data(),sizeof(address));out.family=6;out.port=ntohs(address.sin6_port);
            if(address.sin6_scope_id||!InetNtopA(AF_INET6,&address.sin6_addr,text.data(),static_cast<DWORD>(text.size())))throw std::runtime_error("numeric event IPv6");
        }else throw std::runtime_error("event address family drift");
        out.address=text.data();
    }
    static void WINAPI event(EVENT_RECORD* record) noexcept {
        auto& self=*static_cast<Impl*>(record->UserContext);
        try {
            std::lock_guard lock(self.mutex);
            unsigned index=0;
            for (;index<self.providers.size();++index) if (IsEqualGUID(record->EventHeader.ProviderId,self.providers[index].guid)) break;
            // Infrastructure headers have no workload payload and are ignored.
            // Never retain an unexpected producer's PID, payload or metadata.
            if (index == self.providers.size()) {
                const GUID header{0x68fdd900,0x4a3e,0x11d1,{0x84,0xf4,0x00,0x00,0xf8,0x04,0x64,0xe3}};
                if (!IsEqualGUID(record->EventHeader.ProviderId,header)) self.bad=true;
                return;
            }
            const auto pid=record->EventHeader.ProcessId;
            if (std::find(self.known.begin(),self.known.end(),pid) == self.known.end() || self.observations.size() >= 4096) { self.bad=true; return; }
            ULONG size{};
            if (TdhGetEventInformation(record,0,nullptr,nullptr,&size) != ERROR_INSUFFICIENT_BUFFER || size > 65536) { self.bad=true; return; }
            std::vector<unsigned char> data(size);
            auto* information=reinterpret_cast<TRACE_EVENT_INFO*>(data.data());
            if (TdhGetEventInformation(record,0,nullptr,information,&size) != ERROR_SUCCESS) { self.bad=true; return; }
            std::string schema;
            for (ULONG i=0;i<information->TopLevelPropertyCount;++i) {
                const auto& property=information->EventPropertyInfoArray[i];
                if (property.NameOffset >= size) { self.bad=true; return; }
                if (!schema.empty()) schema += ',';
                schema += identifier(reinterpret_cast<const wchar_t*>(data.data()+property.NameOffset),(size-property.NameOffset)/sizeof(wchar_t));
                schema += ':'+std::to_string(static_cast<unsigned>(property.Flags));
            }
            Observation out{index,pid,record->EventHeader.EventDescriptor.Id,
                record->EventHeader.EventDescriptor.Version,record->EventHeader.EventDescriptor.Opcode,
                record->UserDataLength,record->EventHeader.TimeStamp.QuadPart,schema.empty()?"none":schema};
            out.tid=record->EventHeader.ThreadId;decode(record,out);self.observations.push_back(std::move(out));
        } catch (const std::exception& error) { self.failure=error.what();self.bad=true; }
        catch (...) { self.bad=true; }
    }
    static ULONG WINAPI buffer(EVENT_TRACE_LOGFILEW* trace) noexcept {
        auto& self=*static_cast<Impl*>(trace->Context);
        if (trace->EventsLost) self.bad=true;
        return TRUE;
    }
    void disable() noexcept {
        for (auto& provider : providers) if (provider.enabled) {
            const auto status=EnableTraceEx2(session,&provider.guid,EVENT_CONTROL_CODE_DISABLE_PROVIDER,0,0,0,0,nullptr);
            if (status != ERROR_SUCCESS) bad=true;
            provider.enabled=false;
        }
    }
    void cleanup() noexcept {
        if (session) {
            disable();
            const auto status=ControlTraceW(session,name.c_str(),properties(),EVENT_TRACE_CONTROL_STOP);
            if (status != ERROR_SUCCESS) bad=true;
            session=0;
        }
        if (consumer != INVALID_PROCESSTRACE_HANDLE) {
            const auto status=CloseTrace(consumer);
            if (status != ERROR_SUCCESS && status != ERROR_CTX_CLOSE_PENDING) bad=true;
            consumer=INVALID_PROCESSTRACE_HANDLE;
        }
        if (worker.joinable()) worker.join();
    }
};
OwnedEtw::OwnedEtw() : impl_(std::make_unique<Impl>()) {}
OwnedEtw::~OwnedEtw() { impl_->cleanup(); }
void OwnedEtw::start() {
    auto& p=*impl_;
    static std::atomic<unsigned> next{};p.ordinal=++next;
    auto began=std::chrono::steady_clock::now();
    LARGE_INTEGER tick{}; if (!QueryPerformanceCounter(&tick)) throw std::runtime_error("probe session identity clock");
    p.name=L"WgcOwnedEgress-"+std::to_wstring(GetCurrentProcessId())+L"-"+std::to_wstring(tick.QuadPart);
    p.storage.resize(sizeof(EVENT_TRACE_PROPERTIES)+(p.name.size()+1)*sizeof(wchar_t));
    auto* properties=p.properties(); properties->Wnode.BufferSize=static_cast<ULONG>(p.storage.size());
    properties->Wnode.Flags=WNODE_FLAG_TRACED_GUID; properties->Wnode.ClientContext=1;
    properties->BufferSize=64;properties->MinimumBuffers=4;properties->MaximumBuffers=16;properties->FlushTimer=1;
    properties->LogFileMode=EVENT_TRACE_REAL_TIME_MODE|EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;properties->LoggerNameOffset=sizeof(EVENT_TRACE_PROPERTIES);
    // EnableFlags and LogFileNameOffset remain zero. No provider is enabled by
    // StartTrace, no disk trace is created, and an existing session is rejected.
    TRACEHANDLE candidate{};
    began=std::chrono::steady_clock::now();
    checked(StartTraceW(&candidate,p.name.c_str(),properties),"owned StartTraceW");p.session=candidate;p.stage("start_trace",began);
    p.log.LoggerName=p.name.data();p.log.Context=&p;
    p.log.ProcessTraceMode=PROCESS_TRACE_MODE_REAL_TIME|PROCESS_TRACE_MODE_EVENT_RECORD|PROCESS_TRACE_MODE_RAW_TIMESTAMP;
    p.log.EventRecordCallback=Impl::event;p.log.BufferCallback=Impl::buffer;
    began=std::chrono::steady_clock::now();p.consumer=OpenTraceW(&p.log);
    if (p.consumer == INVALID_PROCESSTRACE_HANDLE) throw std::runtime_error("owned OpenTraceW status="+std::to_string(GetLastError()));
    p.stage("open_trace",began);
    const auto handle=p.consumer;
    began=std::chrono::steady_clock::now();p.worker=std::thread([&p,handle]{auto input=handle;p.process_status=ProcessTrace(&input,1,nullptr,nullptr);});p.stage("consumer_start",began);
    std::puts("ETW_BEGIN providers=3 filter=pid payload-values=socket-fields-only");std::fflush(stdout);
}
void OwnedEtw::live(std::span<const DWORD> pids) {
    auto& p=*impl_;
    if (pids.size()!=1 || pids.front()==0 || p.updates) throw std::runtime_error("one immutable owned PID filter per session required");
    { std::lock_guard lock(p.mutex); for (auto pid:pids) if (std::find(p.known.begin(),p.known.end(),pid)==p.known.end()) p.known.push_back(pid); }
    EVENT_FILTER_DESCRIPTOR filter{};
    filter.Type=EVENT_FILTER_TYPE_PID;filter.Ptr=reinterpret_cast<ULONGLONG>(pids.data());filter.Size=static_cast<ULONG>(pids.size_bytes());
    ENABLE_TRACE_PARAMETERS parameters{};parameters.Version=ENABLE_TRACE_PARAMETERS_VERSION_2;
    parameters.EnableFilterDesc=&filter;parameters.FilterDescCount=1;
    const auto began=std::chrono::steady_clock::now();
    for (auto& provider:p.providers) {
        // No path calls ENABLE_PROVIDER without this exact, nonempty scope.
        const auto status=EnableTraceEx2(p.session,&provider.guid,EVENT_CONTROL_CODE_ENABLE_PROVIDER,TRACE_LEVEL_VERBOSE,0,0,1000,&parameters);
        if (status != ERROR_SUCCESS) { p.disable(); checked(status,"PID-scoped EnableTraceEx2"); }
        provider.enabled=true;
    }
    ++p.updates;
    std::printf("ETW_FILTER count=%zu pids=",pids.size());
    for (std::size_t i=0;i<pids.size();++i) std::printf("%s%lu",i?",":"",pids[i]);
    const auto elapsed=std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now()-began).count();
    std::printf(" before-continue=1 enableUs=%lld\n",static_cast<long long>(elapsed));std::fflush(stdout);
}
void OwnedEtw::finish() {
    auto& p=*impl_;
    auto began=std::chrono::steady_clock::now();p.disable();p.stage("disable",began);
    began=std::chrono::steady_clock::now();
    checked(ControlTraceW(p.session,p.name.c_str(),p.properties(),EVENT_TRACE_CONTROL_STOP),"owned trace stop");p.session=0;p.stage("stop",began);
    // Let ProcessTrace drain the stopped session before closing its handle.
    began=std::chrono::steady_clock::now();if (p.worker.joinable()) p.worker.join();p.stage("drain",began);
    began=std::chrono::steady_clock::now();checked(CloseTrace(p.consumer),"owned CloseTrace");p.consumer=INVALID_PROCESSTRACE_HANDLE;p.stage("close",began);
    checked(p.process_status.load(),"owned ProcessTrace");
    const auto& statistics=*p.properties();
    if (statistics.EventsLost||statistics.LogBuffersLost||statistics.RealTimeBuffersLost||p.bad) throw std::runtime_error("ETW coverage/decode/loss/cleanup failure: "+p.failure);
    std::array<unsigned,3> counts{};
    for (const auto& event:p.observations) {
        ++counts[event.provider];
        std::printf("ETW_EVENT provider=%s pid=%lu id=%u version=%u opcode=%u bytes=%u qpc=%lld schema=%s kind=%s socket=%llu status=%llu family=%llu type=%llu protocol=%llu address=%s port=%llu providerSocket=%llu tid=%lu\n",
            p.providers[event.provider].label,event.pid,static_cast<unsigned>(event.id),static_cast<unsigned>(event.version),static_cast<unsigned>(event.opcode),static_cast<unsigned>(event.bytes),
            static_cast<long long>(event.time),event.schema.c_str(),event.kind.c_str(),static_cast<unsigned long long>(event.socket),static_cast<unsigned long long>(event.status),static_cast<unsigned long long>(event.family),static_cast<unsigned long long>(event.type),static_cast<unsigned long long>(event.protocol),event.address.c_str(),static_cast<unsigned long long>(event.port),static_cast<unsigned long long>(event.provider_socket),event.tid);
    }
    std::printf("ETW_END pid=%lu events=%zu sockets=%u name_resolution=%u dns_client=%u filter_updates=%u lost=0 stopped=1 drained=1 qualification=unavailable\n",
        p.known.front(),p.observations.size(),counts[0],counts[1],counts[2],p.updates);
    // A parent whose only operation is spawning a worker need not emit socket
    // events. The independent receiver requires events from each actual sender.
}
