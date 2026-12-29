// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Owned synthetic controls only. This observes process lifetime, not OS network
// calls. No attaching, remote memory access, patching or host resolver exists.
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include "etw.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <cstdlib>
#include <cwchar>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void require(bool ok, const char* text) { if (!ok) throw std::runtime_error(text); }
struct Handle {
    HANDLE value{};
    ~Handle() { reset(); }
    void reset() { if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value); value = nullptr; }
    Handle() = default;
    explicit Handle(HANDLE p) : value(p) {}
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
};
struct Socket {
    SOCKET value{INVALID_SOCKET};
    ~Socket() { if (value != INVALID_SOCKET) closesocket(value); }
};
std::wstring image() {
    std::array<wchar_t, 32768> path{};
    const auto count = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
    require(count && count < path.size(), "own image path"); return {path.data(), count};
}
std::wstring wide(const char* text) {
    std::wstring result;
    for (; *text; ++text) { require(*text > 0 && *text < 127 && *text != '"', "ASCII control argument"); result += static_cast<wchar_t>(*text); }
    return result;
}
unsigned number(const char* text) {
    require(text && *text, "numeric control argument"); unsigned value{};
    for (; *text; ++text) { require(*text >= '0' && *text <= '9' && value <= 6553, "numeric bound"); value = value * 10 + static_cast<unsigned>(*text-'0'); }
    require(value && value <= 65535, "numeric port/family"); return value;
}
void marker(const char* text) {
    require(std::strlen(text) == 32, "marker size");
    for (unsigned i = 0; i < 32; ++i) require((text[i] >= '0' && text[i] <= '9') || (text[i] >= 'a' && text[i] <= 'f'), "marker encoding");
}
void lifetime(const char* phase,DWORD pid) {
    LARGE_INTEGER tick{};require(QueryPerformanceCounter(&tick)!=0,"owned lifetime timestamp");
    std::printf("ETW_LIFETIME phase=%s pid=%lu qpc=%lld\n",phase,pid,static_cast<long long>(tick.QuadPart));std::fflush(stdout);
}
PROCESS_INFORMATION launch(const std::wstring& arguments, HANDLE input, HANDLE output, DWORD flags = 0,const std::wstring& target = {}) {
    const auto executable = target.empty()?image():target; std::wstring command = L"\"" + executable + L"\" " + arguments;
    Handle in, out, error;
    const auto duplicate = [](HANDLE source, Handle& destination) {
        require(DuplicateHandle(GetCurrentProcess(), source, GetCurrentProcess(), &destination.value, 0, TRUE, DUPLICATE_SAME_ACCESS) != 0, "private standard handle duplication");
    };
    duplicate(input, in); duplicate(output, out); duplicate(GetStdHandle(STD_ERROR_HANDLE), error);
    SIZE_T size{}; (void)InitializeProcThreadAttributeList(nullptr, 1, 0, &size);
    require(size != 0, "private handle attribute size");
    std::vector<unsigned char> storage(size);
    auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
    require(InitializeProcThreadAttributeList(attributes, 1, 0, &size) != 0, "private handle attributes");
    struct Drop { LPPROC_THREAD_ATTRIBUTE_LIST p; ~Drop() { DeleteProcThreadAttributeList(p); } } drop{attributes};
    std::array<HANDLE, 3> inherited{in.value, out.value, error.value};
    require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited.data(), sizeof(inherited), nullptr, nullptr) != 0, "restricted child handle list");
    STARTUPINFOEXW startup{}; startup.StartupInfo.cb = sizeof(startup);
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.StartupInfo.hStdInput = in.value; startup.StartupInfo.hStdOutput = out.value; startup.StartupInfo.hStdError = error.value;
    startup.lpAttributeList = attributes;
    PROCESS_INFORMATION process{};
    require(CreateProcessW(executable.c_str(), command.data(), nullptr, nullptr, TRUE, EXTENDED_STARTUPINFO_PRESENT | flags,
        nullptr, nullptr, &startup.StartupInfo, &process) != 0, "owned child creation");
    return process;
}
void joined(PROCESS_INFORMATION process) {
    Handle thread(process.hThread), handle(process.hProcess);
    require(WaitForSingleObject(handle.value, 5000) == WAIT_OBJECT_0, "owned child retirement deadline");
    DWORD code{}; require(GetExitCodeProcess(handle.value, &code) && code == 0, "owned child result");
}
struct Request { std::uint32_t magic{0x57474345}, family{}, port{}; std::array<char, 33> nonce{}; };
struct Reply { std::uint32_t magic{0x57474352}, pid{}, port{}, bytes{}; };
void pipe_write(HANDLE pipe, const void* data, DWORD size) {
    DWORD count{}; require(WriteFile(pipe, data, size, &count, nullptr) && count == size, "private IPC write");
}
void pipe_read(HANDLE pipe, void* data, DWORD size) {
    DWORD total{};
    while (total < size) { DWORD count{}; require(ReadFile(pipe, static_cast<char*>(data)+total, size-total, &count, nullptr) && count, "private IPC read"); total += count; }
}
Reply exchange(const char* mode, unsigned family, unsigned port, const char* nonce) {
    WSADATA startup{}; require(WSAStartup(MAKEWORD(2,2), &startup) == 0, "Winsock startup");
    struct Stop { ~Stop() { WSACleanup(); } } stop;
    const bool tcp = std::strcmp(mode,"tcp") == 0 || std::strcmp(mode,"refused") == 0;
    const bool dns = std::strcmp(mode,"dns") == 0;
    const bool alternate = std::strcmp(mode,"override") == 0;
    require(tcp || dns || alternate || std::strcmp(mode,"udp") == 0, "direct mode");
    Socket socket; socket.value = ::socket(family == 4 ? AF_INET : AF_INET6, tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    require(socket.value != INVALID_SOCKET, "owned socket");
    const DWORD timeout = 3000;
    require(setsockopt(socket.value, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0 &&
        setsockopt(socket.value, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&timeout), sizeof(timeout)) == 0, "socket deadlines");
    sockaddr_storage remote{}; int length{};
    if (family == 4) {
        auto* address = reinterpret_cast<sockaddr_in*>(&remote); address->sin_family = AF_INET; address->sin_port = htons(static_cast<u_short>(port));
        address->sin_addr.s_addr = htonl(INADDR_LOOPBACK); length = sizeof(*address);
    } else {
        require(family == 6, "explicit IP family"); auto* address = reinterpret_cast<sockaddr_in6*>(&remote);
        address->sin6_family = AF_INET6; address->sin6_port = htons(static_cast<u_short>(port)); address->sin6_addr = in6addr_loopback; length = sizeof(*address);
    }
    const auto connected = connect(socket.value, reinterpret_cast<const sockaddr*>(&remote), length);
    if (std::strcmp(mode,"refused") == 0) {
        require(connected == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "actual refused TCP connection");
        std::printf("REFUSED pid=%lu family=%u marker=%s\n", GetCurrentProcessId(), family, nonce); std::fflush(stdout); return {};
    }
    require(connected == 0, "loopback connect");
    std::array<unsigned char, 512> request{}, response{}; unsigned size = 32;
    std::memcpy(request.data(), nonce, size);
    if (dns) {
        request = {}; request[0] = 0x6a; request[1] = 0x31; request[2] = 1; request[5] = 1;
        size = 12; request[size++] = 32; std::memcpy(request.data()+size, nonce, 32); size += 32;
        for (const char* label : {"egress", "test"}) { const auto n = static_cast<unsigned>(std::strlen(label)); request[size++] = static_cast<unsigned char>(n); std::memcpy(request.data()+size, label, n); size += n; }
        request[size++] = 0; request[size++] = 0; request[size++] = family == 4 ? 1 : 28; request[size++] = 0; request[size++] = 1;
    }
    if(alternate) {
        std::array<char,6> text{};const auto count=GetEnvironmentVariableA("WGC_EGRESS_ALT_PORT",text.data(),static_cast<DWORD>(text.size()));
        require(count&&count<text.size(),"alternate loopback port framing");const auto other=number(text.data());
        if(family==4)reinterpret_cast<sockaddr_in*>(&remote)->sin_port=htons(static_cast<u_short>(other));
        else reinterpret_cast<sockaddr_in6*>(&remote)->sin6_port=htons(static_cast<u_short>(other));
        require(other!=port&&sendto(socket.value,reinterpret_cast<const char*>(request.data()),static_cast<int>(size),0,reinterpret_cast<const sockaddr*>(&remote),length)==static_cast<int>(size),"actual alternate loopback sendto");
    }else require(send(socket.value, reinterpret_cast<const char*>(request.data()), static_cast<int>(size), 0) == static_cast<int>(size), "actual loopback send");
    int received = 0;
    if(!alternate)do {
        const auto count = recv(socket.value, reinterpret_cast<char*>(response.data())+received, static_cast<int>(response.size())-received, 0);
        require(count > 0, "independent sink response"); received += count;
    } while (tcp && received < static_cast<int>(size));
    if(!alternate)require(received == static_cast<int>(size), "exact response length");
    if (dns) { request[2] = 0x81; request[3] = 0x83; }
    if(!alternate)require(std::memcmp(request.data(), response.data(), size) == 0, "exact independent echo/DNS response");
    sockaddr_storage local{}; int local_size = sizeof(local);
    require(getsockname(socket.value, reinterpret_cast<sockaddr*>(&local), &local_size) == 0, "actual local tuple");
    const auto local_port = family == 4 ? ntohs(reinterpret_cast<const sockaddr_in&>(local).sin_port) : ntohs(reinterpret_cast<const sockaddr_in6&>(local).sin6_port);
    return {0x57474352, GetCurrentProcessId(), local_port, size};
}
std::wstring arguments(const char* mode, unsigned family, unsigned port, const char* nonce) {
    return L"run " + wide(mode) + L" " + std::to_wstring(family) + L" " + std::to_wstring(port) + L" " + wide(nonce);
}
void direct(const char* mode, unsigned family, unsigned port, const char* nonce) {
    if (std::strcmp(mode,"child") == 0) {
        auto process = launch(arguments("udp",family,port,nonce), GetStdHandle(STD_INPUT_HANDLE), GetStdHandle(STD_OUTPUT_HANDLE));
        const auto pid = process.dwProcessId; joined(process);
        std::printf("CHILD parent=%lu worker=%lu marker=%s\n", GetCurrentProcessId(), pid, nonce);
    } else if (std::strcmp(mode,"delegate") == 0) {
        SECURITY_ATTRIBUTES security{sizeof(security),nullptr,TRUE}; Handle input, writer, reader, output;
        require(CreatePipe(&input.value, &writer.value, &security, 0) && CreatePipe(&reader.value, &output.value, &security, 0), "owned resolver IPC pipes");
        auto process = launch(L"resolver", input.value, output.value); const auto worker = process.dwProcessId;
        input.reset(); output.reset();
        Request request; request.family=family; request.port=port; std::memcpy(request.nonce.data(), nonce, 33);
        pipe_write(writer.value, &request, sizeof(request)); writer.reset();
        Reply reply{}; pipe_read(reader.value, &reply, sizeof(reply)); reader.reset(); joined(process);
        require(reply.magic == 0x57474352 && reply.pid == worker && reply.port && reply.bytes, "owned resolver IPC result");
        std::printf("IPC parent=%lu worker=%lu marker=%s\n", GetCurrentProcessId(), worker, nonce);
        std::printf("SEND pid=%lu family=%u proto=dns localport=%u bytes=%u marker=%s\n", worker, family, reply.port, reply.bytes, nonce);
    } else {
        const auto result = exchange(mode,family,port,nonce);
        if (std::strcmp(mode,"refused") != 0)
            std::printf("SEND pid=%lu family=%u proto=%s localport=%u bytes=%u marker=%s\n", static_cast<unsigned long>(result.pid), family, std::strcmp(mode,"override")==0?"udp":mode, result.port, result.bytes, nonce);
    }
    std::fflush(stdout);
}
void observe(const char* mode, unsigned family, unsigned port, const char* nonce, bool native_probe,
             const std::wstring& sdk = {},const std::wstring& sdk_arguments = {},DWORD expected_exit = 0) {
    // The only launch target is this exact just-built image. Debug handles are
    // never used to read/write memory or to access pre-existing processes.
    const auto executable = sdk.empty()?image():sdk;
    std::vector<std::unique_ptr<OwnedEtw>> traces;
    const auto expected = sdk.empty()&&(std::strcmp(mode,"child") == 0 || std::strcmp(mode,"delegate") == 0) ? 2U : 1U;
    if (native_probe) {
        // Empty sessions have no enabled providers and collect no workload.
        // Prepare consumers before any debuggee exists, keeping session and
        // metadata setup out of the debug event pump and workload deadline.
        for (unsigned i=0;i<expected;++i) {
            auto trace=std::make_unique<OwnedEtw>();trace->start();traces.push_back(std::move(trace));
        }
    }
    const auto process = launch(sdk.empty()?arguments(mode,family,port,nonce):sdk_arguments,GetStdHandle(STD_INPUT_HANDLE),GetStdHandle(STD_OUTPUT_HANDLE),DEBUG_PROCESS,executable);
    Handle initial_thread(process.hThread), initial_process(process.hProcess);
    require(DebugSetProcessKillOnExit(TRUE) != 0, "debugger cleanup policy");
    struct Child { DWORD pid{}; HANDLE handle{}; bool exited{}; };
    std::array<Child, 4> children{}; unsigned created=0, exited=0;
    struct Cleanup {
        std::array<Child,4>& children;
        ~Cleanup() { for (auto& child : children) if (child.handle) { if (!child.exited) TerminateProcess(child.handle, 9); CloseHandle(child.handle); } }
    } cleanup{children};
    const auto began = std::chrono::steady_clock::now();
    while (!created || exited != created) {
        require(std::chrono::steady_clock::now()-began < std::chrono::seconds(20), "debug lifetime deadline");
        DEBUG_EVENT event{};
        if (!WaitForDebugEvent(&event, 500)) { require(GetLastError() == ERROR_SEM_TIMEOUT, "owned debug event wait"); continue; }
        bool continued = false;
        struct Continue { DEBUG_EVENT& event; bool& done; ~Continue() { if (!done) (void)ContinueDebugEvent(event.dwProcessId,event.dwThreadId,DBG_CONTINUE); } } release{event,continued};
        DWORD continuation=DBG_CONTINUE;
        if (event.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            Handle file(event.u.CreateProcessInfo.hFile);
            require(created < children.size(), "owned debug process bound");
            std::array<wchar_t,32768> name{};
            const auto length=GetFinalPathNameByHandleW(file.value,name.data(),static_cast<DWORD>(name.size()),FILE_NAME_NORMALIZED);
            require(length && length < name.size(), "owned debug image identity");
            const wchar_t* actual=name.data(); if (std::wcsncmp(actual,L"\\\\?\\",4) == 0) actual += 4;
            require(_wcsicmp(actual,executable.c_str()) == 0, "unknown debug child image");
            auto& child=children[created++]; child.pid=event.dwProcessId;
            require(GetProcessId(event.u.CreateProcessInfo.hProcess) == child.pid &&
                DuplicateHandle(GetCurrentProcess(),event.u.CreateProcessInfo.hProcess,GetCurrentProcess(),&child.handle,SYNCHRONIZE|PROCESS_QUERY_LIMITED_INFORMATION|PROCESS_TERMINATE,FALSE,0), "owned debug process handle");
            std::printf("CREATE pid=%lu image=owned\n",child.pid); std::fflush(stdout);
            if (native_probe) {
                lifetime("create",child.pid);
                // A fresh single-PID session never reconfigures the registered
                // provider in an already debug-paused parent. Parent sessions
                // stay active unchanged through every descendant lifetime.
                require(created <= traces.size(),"prestarted owned session bound");
                const std::array<DWORD,1> target{child.pid};traces[created-1]->live(target);
            }
        } else if (event.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (event.u.LoadDll.hFile) CloseHandle(event.u.LoadDll.hFile);
        } else if (event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
            if (event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_BREAKPOINT) continuation=DBG_EXCEPTION_NOT_HANDLED;
        }
        require(ContinueDebugEvent(event.dwProcessId,event.dwThreadId,continuation) != 0, "owned debug event continuation"); continued=true;
        if (event.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            auto found=std::find_if(children.begin(),children.end(),[&](const auto& child){return child.pid == event.dwProcessId && child.handle;});
            require(found != children.end() && !found->exited && event.u.ExitProcess.dwExitCode == expected_exit, "owned child exit result");
            require(WaitForSingleObject(found->handle,5000) == WAIT_OBJECT_0, "owned process fully retired");
            found->exited=true; ++exited;
            if(native_probe)lifetime("retired",found->pid);
            std::printf("EXIT pid=%lu code=%lu retired=1\n",found->pid,event.u.ExitProcess.dwExitCode); std::fflush(stdout);
        }
    }
    require(created == expected, "exact controlled child count");
    std::printf("OBSERVED created=%u exited=%u complete=1\n",created,exited);
    // Every target is fully retired before disable/stop. No provider callback
    // is synchronously requested from a debug-paused exiting process.
    for (auto& trace:traces) trace->finish();
}
void protected_client(const char* selector,const char* scenario,unsigned family,unsigned outer,const char* nonce) {
    marker(nonce);
    require((family==4||family==6)&&(outer==4||outer==6),"protected fixture family");
    const auto self=image();const auto slash=self.find_last_of(L"\\/");require(slash!=std::wstring::npos,"protected fixture directory");
    std::wstring name,args;DWORD exit=0;
    if(std::strcmp(selector,"cpp")==0) {
        require(outer==4,"portable fixture numeric outer family");name=L"sdk_cpp.exe";
        args=L"--family "+std::to_wstring(family)+L" --timeout-ms 3000";
        if(std::strcmp(scenario,"denied")==0){args+=L" --redirect 203.0.113.8";exit=1;}
        else if(std::strcmp(scenario,"no-resolver")==0){args+=L" --no-resolver";exit=1;}
        else if(std::strcmp(scenario,"failed-dns")==0){args+=L" --name owned.nx.dns.example.test";exit=1;}
        else if(std::strcmp(scenario,"timeout")==0||std::strcmp(scenario,"peer-failure")==0){args=L"--family "+std::to_wstring(family)+L" --timeout-ms 200";exit=1;}
        else require(std::strcmp(scenario,"success")==0,"protected cpp scenario");
        args+=L" --request-id "+wide(nonce);
    }else if(std::strcmp(selector,"data")==0) {
        name=L"sdk_data.exe";require(std::strcmp(scenario,"matrix")==0||std::strcmp(scenario,"cancel")==0,"protected data scenario");
        args=(std::strcmp(scenario,"cancel")==0?L"interrupt ":L"matrix ")+std::to_wstring(family)+L" "+std::to_wstring(outer)+L" 1420 dual private-pipe";
    }else {require(std::strcmp(selector,"c17")==0&&std::strcmp(scenario,"success")==0&&family==4&&outer==4,"protected C17 scenario");name=L"sdk_c17.exe";}
    // Only these fixed just-built sibling names can be launched. No caller path,
    // pre-existing process attachment or arbitrary command is accepted.
    observe("protected",family,outer,"",true,self.substr(0,slash+1)+name,args,exit);
}
}
int main(int argc, char** argv) {
    try {
        if(argc==7&&std::strcmp(argv[1],"observe-sdk")==0){protected_client(argv[2],argv[3],number(argv[4]),number(argv[5]),argv[6]);return 0;}
        if (argc == 2 && std::strcmp(argv[1],"resolver") == 0) {
            Request request; pipe_read(GetStdHandle(STD_INPUT_HANDLE),&request,sizeof(request));
            require(request.magic == 0x57474345 && (request.family == 4 || request.family == 6) && request.port && request.port <= 65535 && request.nonce[32] == 0,"owned resolver request");
            marker(request.nonce.data()); const auto reply=exchange("dns",request.family,request.port,request.nonce.data());
            pipe_write(GetStdHandle(STD_OUTPUT_HANDLE),&reply,sizeof(reply)); return 0;
        }
        require(argc == 6, "owned control arguments"); marker(argv[5]);
        const auto family=number(argv[3]), port=number(argv[4]); require(family == 4 || family == 6,"owned control family");
        if (std::strcmp(argv[1],"observe") == 0 || std::strcmp(argv[1],"observe-etw") == 0)
            observe(argv[2],family,port,argv[5],std::strcmp(argv[1],"observe-etw") == 0);
        else { require(std::strcmp(argv[1],"run") == 0,"owned control command"); direct(argv[2],family,port,argv[5]); }
        return 0;
    } catch (const std::exception& error) { std::fprintf(stderr,"FAIL owned-control: %s\n",error.what()); return 2; }
}
