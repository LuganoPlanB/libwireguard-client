// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "wireguard_client.h"
#include "config.hpp"
#include "config_fixture.h"
#include "peer.h"
#include <windows.h>
#include <array>
#include <algorithm>
#include <atomic>
#include <barrier>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <memory>
#include <mutex>
#include <new>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <vector>
#if defined(WGC_CONTRACT_TEARDOWN)
#include "internal/engine.hpp"
#include "internal/owner.hpp"
#include "../../../src/platform/windows/native.hpp"
#include "../../integration/lifetime_driver.h"
#endif

extern "C" wgc_error contract_c_open(const wgc_config*, wgc_tunnel**);
extern "C" wgc_error contract_c_status(wgc_tunnel*, wgc_tunnel_status*);
namespace {
using namespace std::chrono_literals;
std::atomic<int> fail_at{}, allocation_calls{}, allocation_kind{}, wipe_failures{}, snapshots_freed{};
std::atomic<int> calloc_at{}, calloc_calls{};
std::atomic<int> engine_stage{}, engine_fault_calls{};
static_assert(std::is_standard_layout_v<wgc::ConfigSnapshot>);
std::array<std::atomic<void*>, 32> snapshots{};
decltype(&::WaitForMultipleObjects) original_wait = &::WaitForMultipleObjects;
std::atomic<DWORD> observed_thread{};
std::atomic<HANDLE> observed_event{};
DWORD WINAPI observed_wait(DWORD count, const HANDLE* handles, BOOL all, DWORD milliseconds) {
    if (GetCurrentThreadId() == observed_thread.load()) {
        const auto entered = observed_event.load(); if (entered) SetEvent(entered);
    }
    return original_wait(count, handles, all, milliseconds);
}
void require(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
struct WaitProbe {
    HANDLE entered{};
    std::array<IMAGE_THUNK_DATA64*, 4> slots{};
    unsigned count{};
    WaitProbe() {
        entered = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        require(entered != nullptr, "native wait observation event");
        auto* base = reinterpret_cast<unsigned char*>(GetModuleHandleW(nullptr));
        auto* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(base);
        auto* nt = reinterpret_cast<IMAGE_NT_HEADERS64*>(base + dos->e_lfanew);
        auto* imports = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(base + nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
        for (; imports->Name; ++imports) {
            auto* slot = reinterpret_cast<IMAGE_THUNK_DATA64*>(base + imports->FirstThunk);
            for (; slot->u1.Function; ++slot) if (slot->u1.Function == reinterpret_cast<ULONG_PTR>(original_wait)) {
                if (count == slots.size()) std::abort();
                DWORD previous{}, ignored{};
                if (!VirtualProtect(&slot->u1.Function, sizeof(slot->u1.Function), PAGE_READWRITE, &previous)) std::abort();
                slots[count++] = slot; slot->u1.Function = reinterpret_cast<ULONG_PTR>(&observed_wait);
                if (!VirtualProtect(&slot->u1.Function, sizeof(slot->u1.Function), previous, &ignored)) std::abort();
            }
        }
        if (!count) { CloseHandle(entered); entered = nullptr; throw std::runtime_error("native wait import missing"); }
        observed_event = entered;
    }
    ~WaitProbe() {
        observed_thread = 0; observed_event = nullptr;
        for (unsigned index = 0; index < count; ++index) {
            DWORD previous{}, ignored{};
            if (!VirtualProtect(&slots[index]->u1.Function, sizeof(slots[index]->u1.Function), PAGE_READWRITE, &previous)) std::abort();
            slots[index]->u1.Function = reinterpret_cast<ULONG_PTR>(original_wait);
            if (!VirtualProtect(&slots[index]->u1.Function, sizeof(slots[index]->u1.Function), previous, &ignored)) std::abort();
        }
        if (entered) CloseHandle(entered);
    }
};
void checked_free(void* pointer) noexcept {
    if (!pointer) return;
    for (auto& slot : snapshots) {
        void* expected = pointer;
        if (slot.compare_exchange_strong(expected, nullptr)) {
            unsigned combined{};
            // ConfigSnapshot is standard-layout; its first member owns 96 key
            // bytes. Inspect storage after destruction and before deallocation.
            const auto* bytes = static_cast<const unsigned char*>(pointer);
            for (unsigned index = 0; index < 96; ++index) combined |= bytes[index];
            if (combined) ++wipe_failures;
            ++snapshots_freed; break;
        }
    }
    std::free(pointer);
}
struct Fixture {
    HANDLE input{}, output{}, process{}, thread{};
    std::array<std::uint8_t, 32> client_private{}, client_public{}, server_private{}, server_public{};
    config_fixture values{};
    bool cleanup_failure{};
    explicit Fixture(const wchar_t* executable, bool psk = false, bool silent = false) {
        try {
            require(contract_identity(client_private.data(), client_public.data()) == 0 &&
                contract_identity(server_private.data(), server_public.data()) == 0, "synthetic identity setup");
            SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
            HANDLE child_input{}, child_output{};
            require(CreatePipe(&child_input, &input, &security, 0) != FALSE, "peer input pipe");
            struct Close { HANDLE& value; ~Close() { if (value) CloseHandle(value); } } close_input{child_input};
            require(CreatePipe(&output, &child_output, &security, 0) != FALSE, "peer output pipe");
            Close close_output{child_output};
            require(SetHandleInformation(input, HANDLE_FLAG_INHERIT, 0) && SetHandleInformation(output, HANDLE_FLAG_INHERIT, 0), "parent pipes noninherited");
            SIZE_T bytes{};
            (void)InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
            std::vector<std::byte> storage(bytes);
            auto* attributes = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(storage.data());
            require(InitializeProcThreadAttributeList(attributes, 1, 0, &bytes) != FALSE, "peer handle list setup");
            struct Attributes { LPPROC_THREAD_ATTRIBUTE_LIST value; ~Attributes() { DeleteProcThreadAttributeList(value); } } cleanup{attributes};
            HANDLE inherited[2] = {child_input, child_output};
            require(UpdateProcThreadAttribute(attributes, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherited, sizeof(inherited), nullptr, nullptr) != FALSE, "peer handle list");
            STARTUPINFOEXW startup{}; startup.StartupInfo.cb = sizeof(startup);
            startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            startup.StartupInfo.hStdInput = child_input; startup.StartupInfo.hStdOutput = child_output; startup.StartupInfo.hStdError = child_output;
            startup.lpAttributeList = attributes; PROCESS_INFORMATION created{};
            require(CreateProcessW(executable, nullptr, nullptr, nullptr, TRUE,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_NO_WINDOW, nullptr, nullptr, &startup.StartupInfo, &created) != FALSE, "peer process");
            process = created.hProcess; thread = created.hThread;
            CloseHandle(child_input); child_input = nullptr; CloseHandle(child_output); child_output = nullptr;
            contract_peer_profile profile{};
            std::memcpy(profile.private_key, server_private.data(), 32); std::memcpy(profile.client_public, client_public.data(), 32);
            std::memset(profile.psk, 5, 32); profile.use_psk = psk ? 1u : 0u;
            profile.silent = silent ? 1u : 0u;
            DWORD written{}; const auto sent = WriteFile(input, &profile, sizeof(profile), &written, nullptr);
            contract_wipe(&profile, sizeof(profile)); require(sent && written == sizeof(profile), "peer profile transfer");
            const auto deadline = std::chrono::steady_clock::now() + 5s;
            DWORD available{};
            while (std::chrono::steady_clock::now() < deadline) {
                if (!PeekNamedPipe(output, nullptr, 0, nullptr, &available, nullptr) || available >= sizeof(std::uint16_t)) break;
                if (WaitForSingleObject(process, 0) == WAIT_OBJECT_0) break;
                std::this_thread::sleep_for(1ms);
            }
            require(available >= sizeof(std::uint16_t), "peer startup deadline");
            std::uint16_t port{}; DWORD received{};
            require(ReadFile(output, &port, sizeof(port), &received, nullptr) && received == sizeof(port) && port, "numeric peer port");
            config_fixture_init(&values);
            std::memcpy(values.private_key, client_private.data(), 32); std::memcpy(values.peer_key, server_public.data(), 32);
            values.config.peer.port = port; values.config.resolver = nullptr; values.config.keepalive_seconds = 1;
            if (psk) { values.config.preshared_key = values.psk; values.config.preshared_key_size = 32; }
        } catch (...) { finish(); throw; }
    }
    ~Fixture() { finish(); }
    void finish() noexcept {
        if (input) { CloseHandle(input); input = nullptr; }
        if (process) {
            if (WaitForSingleObject(process, 5000) != WAIT_OBJECT_0) { cleanup_failure = true; TerminateProcess(process, 91); (void)WaitForSingleObject(process, 2000); }
            DWORD result{}; if (!GetExitCodeProcess(process, &result) || result) cleanup_failure = true;
            DWORD available{};
            if (output && PeekNamedPipe(output, nullptr, 0, nullptr, &available, nullptr) && available >= sizeof(contract_peer_report)) {
                contract_peer_report report{}; DWORD received{};
                if (ReadFile(output, &report, sizeof(report), &received, nullptr) && received == sizeof(report))
                    std::fprintf(stderr, "peer queued=%llu acked=%llu eof=%u rx-drops=%llu tx-refused=%llu alloc-failures=%llu window=%u unsent=%u unacked=%u retransmits=%u\n",
                        static_cast<unsigned long long>(report.echo_queued), static_cast<unsigned long long>(report.echo_acked), report.eof_seen,
                        static_cast<unsigned long long>(report.rx_drops), static_cast<unsigned long long>(report.tx_refused),
                        static_cast<unsigned long long>(report.alloc_failures), report.send_window, report.unsent_bytes, report.unacked_bytes, report.retransmits);
            }
            CloseHandle(process); process = nullptr;
        }
        if (thread) { CloseHandle(thread); thread = nullptr; }
        if (output) { CloseHandle(output); output = nullptr; }
        contract_wipe(client_private.data(), client_private.size()); contract_wipe(server_private.data(), server_private.size());
        contract_wipe(&values, sizeof(values));
    }
};
struct Tunnel { wgc_tunnel* value{}; ~Tunnel() { wgc_release(value); } };
struct Datagram { wgc_datagram* value{}; ~Datagram() { wgc_udp_release(value); } };
struct Stream { wgc_stream* value{}; ~Stream() { wgc_stream_release(value); } };
struct Actors {
    std::mutex mutex;
    std::condition_variable changed;
    bool released{};
    std::vector<std::thread> threads;
    bool wait() { std::unique_lock lock(mutex); return changed.wait_for(lock, 3s, [&] { return released; }); }
    void release() { std::lock_guard lock(mutex); released = true; changed.notify_all(); }
    void join() { for (auto& thread : threads) if (thread.joinable()) thread.join(); }
    ~Actors() { release(); join(); }
};
wgc_endpoint endpoint() {
    wgc_endpoint result{}; result.address.family = WGC_IPV4;
    result.address.octets[0] = 10; result.address.octets[1] = 77; result.address.octets[3] = 1; result.port = 7; return result;
}
void udp_echo(wgc_tunnel* tunnel) {
    struct Diagnostic {
        wgc_tunnel* owner;
        int opened{-1}, sent{-1}, received{-1}; // -1 means this operation was not reached.
        std::size_t count{}; bool payload{}, source{};
        ~Diagnostic() {
            wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
            const auto observed = wgc_status(owner, &status);
            std::fprintf(stderr, "udp open=%d send=%d receive=%d count=%llu payload-match=%u source-match=%u status=%d state=%u terminal=%d authenticated=%u tx=%llu rx=%llu\n",
                opened, sent, received, static_cast<unsigned long long>(count), payload ? 1u : 0u, source ? 1u : 0u,
                observed, status.state, status.terminal_error, status.authenticated,
                static_cast<unsigned long long>(status.transmitted_bytes), static_cast<unsigned long long>(status.received_bytes));
        }
    } diagnostic{tunnel};
    Datagram flow; const auto remote = endpoint();
    diagnostic.opened = wgc_udp_open(tunnel, &remote, &flow.value);
    require(diagnostic.opened == WGC_OK, "C API UDP open");
    const std::array<unsigned char, 5> payload{1, 5, 9, 17, 33};
    diagnostic.sent = wgc_udp_send(flow.value, payload.data(), payload.size(), 5000000000);
    require(diagnostic.sent == WGC_OK, "C API UDP send");
    std::array<unsigned char, 5> result{}; wgc_endpoint source{};
    diagnostic.received = wgc_udp_recv(flow.value, result.data(), result.size(), &diagnostic.count, &source, 5000000000);
    diagnostic.payload = result == payload; diagnostic.source = std::memcmp(&source, &remote, sizeof(source)) == 0;
    require(diagnostic.received == WGC_OK && diagnostic.count == payload.size() && diagnostic.payload && diagnostic.source, "authenticated UDP echo");
}
void layout_case(Fixture& f) {
    static_assert(sizeof(wgc_tunnel_status) == 40 && offsetof(wgc_tunnel_status, authenticated) == 32);
    for (std::uint32_t size : {0u, 7u, 8u, 32u, 39u, 41u}) {
        wgc_tunnel_status value; std::memset(&value, 0x5a, sizeof(value)); value.size = size; value.version = WGC_ABI_VERSION;
        const auto before = value;
        require(wgc_status(nullptr, &value) == WGC_UNSUPPORTED && std::memcmp(&before, &value, sizeof(value)) == 0, "unknown status layout unchanged");
    }
    wgc_tunnel_status value; std::memset(&value, 0x5a, sizeof(value)); value.size = sizeof(value); value.version = 2;
    const auto before = value;
    require(wgc_status(nullptr, &value) == WGC_UNSUPPORTED && std::memcmp(&before, &value, sizeof(value)) == 0, "unknown status version unchanged");
    value.version = WGC_ABI_VERSION;
    require(wgc_status(nullptr, &value) == WGC_INVALID && value.state == 0 && value.authenticated == 0, "known status payload reset");
    wgc_tunnel* invalid = reinterpret_cast<wgc_tunnel*>(1);
    require(wgc_open(nullptr, &invalid) == WGC_INVALID && !invalid && wgc_close(nullptr) == WGC_INVALID &&
        wgc_cancel(nullptr) == WGC_INVALID, "null lifecycle outputs"); wgc_release(nullptr);
    config_fixture ipv6; config_fixture_init(&ipv6); config_fixture_ipv6(&ipv6);
    ipv6.config.peer = f.values.config.peer;
    std::memcpy(ipv6.private_key, f.client_private.data(), 32); std::memcpy(ipv6.peer_key, f.server_public.data(), 32);
    Tunnel tunnel; require(wgc_open(&ipv6.config, &tunnel.value) == WGC_OK && wgc_close(tunnel.value) == WGC_OK, "static IPv6 owner lifecycle");
    contract_wipe(&ipv6, sizeof(ipv6));
}
void lifecycle_case(Fixture& f) {
    layout_case(f);
    Tunnel tunnel; require(contract_c_open(&f.values.config, &tunnel.value) == WGC_OK, "C17 open");
    wgc_tunnel* duplicate{};
    require(wgc_open(&f.values.config, &duplicate) == WGC_BUSY && !duplicate, "one process tunnel slot");
    std::memset(f.values.private_key, 0, 32); std::memset(f.values.peer_key, 0, 32); std::memset(f.values.psk, 0, 32);
    udp_echo(tunnel.value);
    wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
    require(contract_c_status(tunnel.value, &status) == WGC_OK && status.state == WGC_STATE_OPEN &&
        status.authenticated == 1 && status.transmitted_bytes && status.received_bytes && status.reserved == 0, "C17 status layout/authentication");
    wgc_tunnel* extra = reinterpret_cast<wgc_tunnel*>(1);
    require(wgc_open(&f.values.config, &extra) == WGC_INVALID && !extra, "invalid config publishes no handle");
    require(wgc_cancel(tunnel.value) == WGC_OK && wgc_status(tunnel.value, &status) == WGC_OK && status.terminal_error == WGC_CANCELED,
        "sticky cancellation status");
    require(wgc_close(tunnel.value) == WGC_OK && wgc_close(tunnel.value) == WGC_OK, "idempotent close");
    require(wgc_status(tunnel.value, &status) == WGC_OK && status.state == WGC_STATE_CLOSED && status.authenticated == 1, "historical closed status");
    std::puts("RESULT lifecycle layout=7 null=4 ipv6-owner=1 cancellation-sticky=1");
}
void progress_case(Fixture& f, const wchar_t* peer_executable) {
    Tunnel tunnel; require(contract_c_open(&f.values.config, &tunnel.value) == WGC_OK, "TCP tunnel open");
    Stream stream;
    const char name[] = "10.77.0.1";
    require(wgc_dial_hostname(tunnel.value, name, sizeof(name) - 1, WGC_IPV4, 7, 5000000000, &stream.value) == WGC_OK, "numeric hostname dial");
    const char* retained{}; std::size_t name_size{};
    require(wgc_stream_server_name(stream.value, &retained, &name_size) == WGC_OK && name_size == sizeof(name) - 1 &&
        std::memcmp(retained, name, name_size) == 0, "copied TLS identity metadata");
    std::array<unsigned char, 20000> payload{}, echoed{};
    for (std::size_t i = 0; i < payload.size(); ++i) payload[i] = static_cast<unsigned char>(i * 17u + 3u);
    std::atomic<bool> read_ok{};
    std::atomic<std::size_t> read_bytes{};
    std::atomic<wgc_error> read_error{WGC_OK};
    std::mutex progress_mutex;
    std::condition_variable progress_changed;
    bool reader_finished{};
    std::size_t offset{}, write_calls{}, peak_outstanding{};
    struct Report {
        std::atomic<bool>& eof; std::atomic<std::size_t>& read; std::atomic<wgc_error>& error; std::size_t& written;
        std::size_t& calls; std::size_t& outstanding;
        ~Report() { std::fprintf(stderr, "progress written=%llu read=%llu read-status=%d eof=%u writes=%llu peak-outstanding=%llu\n",
            static_cast<unsigned long long>(written), static_cast<unsigned long long>(read.load()), error.load(), eof.load() ? 1u : 0u,
            static_cast<unsigned long long>(calls), static_cast<unsigned long long>(outstanding)); }
    } report{read_ok, read_bytes, read_error, offset, write_calls, peak_outstanding};
    const auto deadline = std::chrono::steady_clock::now() + 5s;
    auto remaining = [&]() -> std::uint64_t {
        const auto value = deadline - std::chrono::steady_clock::now();
        return value <= 0s ? 0 : static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(value).count());
    };
    std::thread reader([&] {
        struct Complete {
            std::mutex& mutex; std::condition_variable& changed; bool& finished;
            ~Complete() { std::lock_guard lock(mutex); finished = true; changed.notify_all(); }
        } complete{progress_mutex, progress_changed, reader_finished};
        std::size_t received{};
        while (received < echoed.size()) {
            std::size_t count{};
            const auto capacity = (std::min)(std::size_t{97}, echoed.size() - received);
            const auto result = wgc_read(stream.value, echoed.data() + received, capacity, &count, remaining());
            if (result != WGC_OK || !count || count > capacity) { read_error = result; return; }
            received += count;
            { std::lock_guard lock(progress_mutex); read_bytes = received; }
            progress_changed.notify_all();
        }
        unsigned char byte{}; std::size_t count = 99;
        const auto result = wgc_read(stream.value, &byte, 1, &count, remaining()); read_error = result;
        read_ok = result == WGC_CLOSED && count == 0;
    });
    struct Join { std::thread& thread; wgc_tunnel* tunnel; bool complete{}; ~Join() { if (!complete) (void)wgc_cancel(tunnel); if (thread.joinable()) thread.join(); } } join{reader, tunnel.value};
    bool partial{};
    while (offset < payload.size()) {
        std::size_t count{};
        const auto requested = payload.size() - offset;
        require(wgc_write(stream.value, payload.data() + offset, requested, &count, remaining()) == WGC_OK &&
            count > 0 && count <= requested, "partial write progress");
        if (!offset) partial = count < payload.size();
        offset += count; ++write_calls; peak_outstanding = (std::max)(peak_outstanding, count);
        // Request the whole remainder, then give this accepted prefix bounded
        // echo credit before another write can add to the loopback burst. The
        // reader remains concurrent and every wait shares the original deadline.
        std::unique_lock lock(progress_mutex);
        const bool observed = progress_changed.wait_until(lock, deadline, [&] { return read_bytes.load() == offset || reader_finished; });
        require(observed && read_bytes.load() == offset, "accepted write prefix echoed before next request");
    }
    require(partial && wgc_shutdown_write(stream.value, remaining()) == WGC_OK, "ordered write half-close");
    reader.join(); join.complete = true;
    require(read_ok && echoed == payload, "exact partial TCP echo and EOF");
    std::puts("RESULT progress requested-all=1 prefix-credit=1 bytes=20000 eof=1");
    require(wgc_close(tunnel.value) == WGC_OK, "TCP close");
    require(wgc_stream_server_name(stream.value, &retained, &name_size) == WGC_OK && name_size == sizeof(name) - 1, "identity survives parent close");
    f.finish(); require(!f.cleanup_failure, "original stream peer shutdown");
    Fixture fresh(peer_executable);
    require(fresh.client_public != f.client_public && fresh.server_public != f.server_public, "independent replacement stream identities");
    Tunnel replacement; require(wgc_open(&fresh.values.config, &replacement.value) == WGC_OK, "new tunnel with old stream retained");
    std::size_t rejected = 99; unsigned char byte = 17;
    require(wgc_write(stream.value, &byte, 1, &rejected, 0) == WGC_CLOSED && rejected == 0, "old stream cannot enter new generation");
    udp_echo(replacement.value); require(wgc_close(replacement.value) == WGC_OK, "fresh generation closes with old stream retained");
    fresh.finish(); require(!fresh.cleanup_failure, "replacement stream peer shutdown");
    std::puts("RESULT generation kind=stream independent-peer=1 retained-handle=1 authenticated-udp=1");
}
void stale_case(Fixture& f, const wchar_t* peer_executable) {
    Tunnel original; require(wgc_open(&f.values.config, &original.value) == WGC_OK, "original generation");
    Datagram old; const auto remote = endpoint(); require(wgc_udp_open(original.value, &remote, &old.value) == WGC_OK, "old datagram handle");
    require(wgc_close(original.value) == WGC_OK, "close original generation");
    f.finish(); require(!f.cleanup_failure, "original datagram peer shutdown");
    Fixture fresh(peer_executable);
    require(fresh.client_public != f.client_public && fresh.server_public != f.server_public, "independent replacement datagram identities");
    Tunnel replacement; require(wgc_open(&fresh.values.config, &replacement.value) == WGC_OK, "replacement generation with old handles retained");
    unsigned char byte = 17;
    require(wgc_udp_send(old.value, &byte, 1, 0) == WGC_CLOSED, "stale generation cannot send");
    udp_echo(replacement.value);
    require(wgc_close(replacement.value) == WGC_OK, "replacement close");
    fresh.finish(); require(!fresh.cleanup_failure, "replacement datagram peer shutdown");
    std::puts("RESULT generation kind=datagram independent-peer=1 retained-handle=1 authenticated-udp=1");
}
void cancel_case(Fixture& f) {
    Tunnel tunnel; require(wgc_open(&f.values.config, &tunnel.value) == WGC_OK, "cancel tunnel");
    Datagram flow; const auto remote = endpoint(); require(wgc_udp_open(tunnel.value, &remote, &flow.value) == WGC_OK, "cancel flow");
    WaitProbe probe; std::atomic<wgc_error> result{WGC_INTERNAL};
    std::thread reader([&] { unsigned char byte = 0xa5; std::size_t count = 99; wgc_endpoint source{};
        observed_thread = GetCurrentThreadId(); result = wgc_udp_recv(flow.value, &byte, 1, &count, &source, UINT64_MAX);
        if (count != 0 || byte != 0xa5) result = WGC_INTERNAL;
    });
    struct Join { std::thread& thread; wgc_tunnel* tunnel; ~Join() { (void)wgc_cancel(tunnel); if (thread.joinable()) thread.join(); } } join{reader, tunnel.value};
    require(WaitForSingleObject(probe.entered, 3000) == WAIT_OBJECT_0, "receive reached the native wait");
    require(wgc_close(tunnel.value) == WGC_OK, "close cancels admitted receive");
    reader.join(); require(result == WGC_CANCELED, "admitted cancellation settles without publication");
    std::puts("RESULT cancellation admitted-wait=1 settled=1");
}
void fault_case(Fixture& f) {
    for (int kind = 1; kind <= 2; ++kind) {
        bool success{}; unsigned failures{};
        for (int position = 1; position < 64; ++position) {
            Tunnel candidate; wgc_tunnel* output = reinterpret_cast<wgc_tunnel*>(1);
            allocation_calls = 0; allocation_kind = kind; fail_at = position;
            const auto result = contract_c_open(&f.values.config, &output);
            fail_at = 0;
            if (result == WGC_OK) { candidate.value = output; require(wgc_close(candidate.value) == WGC_OK, "fault-loop success close"); success = true; break; }
            ++failures; require(!output && (kind == 1 ? result == WGC_RESOURCE :
                result == WGC_INTERNAL || (position > 1 && result == WGC_RESOURCE)), "C boundary clears failed open");
            Tunnel retry; require(wgc_open(&f.values.config, &retry.value) == WGC_OK, "rollback permits a new tunnel");
            require(wgc_close(retry.value) == WGC_OK, "rollback retry cleanup");
        }
        require(success && failures >= 5, "startup allocation stages executed");
    }
}
void c_fault_case(Fixture& f) {
    calloc_calls = 0; calloc_at = 1;
    wgc_tunnel* output = reinterpret_cast<wgc_tunnel*>(1);
    const auto result = wgc_open(&f.values.config, &output); calloc_at = 0;
    require(result == WGC_RESOURCE && !output && calloc_calls >= 1, "C bridge allocation failure rollback");
    Tunnel retry; require(wgc_open(&f.values.config, &retry.value) == WGC_OK, "C bridge allocation retry");
    require(wgc_close(retry.value) == WGC_OK, "C bridge retry closes");
    for (int stage = 1; stage <= 3; ++stage) {
        engine_fault_calls = 0; engine_stage = stage; output = reinterpret_cast<wgc_tunnel*>(1);
        const auto failed = wgc_open(&f.values.config, &output); engine_stage = 0;
        require(failed == WGC_RESOURCE && !output && engine_fault_calls == 1, "engine acquisition/configuration/live-up failure");
        Tunnel reopened; require(wgc_open(&f.values.config, &reopened.value) == WGC_OK && wgc_close(reopened.value) == WGC_OK,
            "engine rollback settles workers and frees tunnel slot");
    }
    std::puts("RESULT c-faults executed=4 passed=4 failed=0 skipped=0");
}
void wrong_key_case(Fixture& f, bool wrong = true) {
    if (wrong) { std::memset(f.values.peer_key, 0, 32); f.values.peer_key[0] = 9; }
    Tunnel tunnel; require(wgc_open(&f.values.config, &tunnel.value) == WGC_OK, "wrong peer is locally valid");
    Datagram flow; const auto remote = endpoint(); require(wgc_udp_open(tunnel.value, &remote, &flow.value) == WGC_OK, "wrong-peer flow");
    // A worker can briefly hold the queue lock. This case needs an accepted
    // message to test peer silence, so give local admission a bounded wait.
    unsigned char byte = 17;
    const auto sent = wgc_udp_send(flow.value, &byte, 1, 1'000'000'000);
    if (sent != WGC_OK) std::fprintf(stderr, "negative peer UDP send=%d\n", static_cast<int>(sent));
    require(sent == WGC_OK, "negative peer accepts local UDP queue");
    std::size_t count = 99; wgc_endpoint source{};
    require(wgc_udp_recv(flow.value, &byte, 1, &count, &source, 100000000) == WGC_TIMEOUT && count == 0 && byte == 17, "unauthenticated peer publishes no data");
    wgc_stream* stream = reinterpret_cast<wgc_stream*>(1);
    require(wgc_dial(tunnel.value, &remote, 100000000, &stream) == WGC_TIMEOUT && !stream, "silent TCP deadline");
    wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
    require(wgc_status(tunnel.value, &status) == WGC_OK && status.authenticated == 0 && status.received_bytes == 0, "negative peer publishes no authenticated receive");
    require(wgc_cancel(tunnel.value) == WGC_OK && wgc_status(tunnel.value, &status) == WGC_OK && status.terminal_error == WGC_CANCELED,
        "negative peer retains sticky cancellation");
    require(wgc_close(tunnel.value) == WGC_OK, "wrong-peer teardown");
    require(wgc_status(tunnel.value, &status) == WGC_OK && status.state == WGC_STATE_CLOSED && status.authenticated == 0,
        "closed negative peer remains unauthenticated");
}
void ownership_case(Fixture& f) {
    std::array<Tunnel, 8> handles; std::array<wgc_error, 8> results{};
    Actors opening;
    opening.threads.reserve(8);
    for (std::size_t index = 0; index < handles.size(); ++index)
        opening.threads.emplace_back([&, index] { results[index] = opening.wait() ? wgc_open(&f.values.config, &handles[index].value) : WGC_INTERNAL; });
    opening.release(); opening.join();
    wgc_tunnel* winner{}; unsigned opened{}, busy{};
    for (std::size_t index = 0; index < handles.size(); ++index) {
        if (results[index] == WGC_OK && handles[index].value) { ++opened; winner = handles[index].value; }
        if (results[index] == WGC_BUSY && !handles[index].value) ++busy;
    }
    require(opened == 1 && busy == 7, "eight-way concurrent process slot ownership");
    Actors closing;
    closing.threads.reserve(2);
    closing.threads.emplace_back([&] { results[0] = closing.wait() ? wgc_close(winner) : WGC_INTERNAL; });
    closing.threads.emplace_back([&] { results[1] = closing.wait() ? wgc_close(winner) : WGC_INTERNAL; });
    closing.release(); closing.join();
    require(results[0] == WGC_OK && results[1] == WGC_OK, "serialized concurrent close");
    std::puts("RESULT ownership concurrent-opens=8 ready=1 busy=7 closes=2");
}
void cycles_case(Fixture& f) {
    { Tunnel warm; require(wgc_open(&f.values.config, &warm.value) == WGC_OK && wgc_close(warm.value) == WGC_OK, "warm lifecycle"); }
    DWORD baseline{}; require(GetProcessHandleCount(GetCurrentProcess(), &baseline) != FALSE, "handle baseline");
    for (unsigned index = 0; index < 25; ++index) {
        { Tunnel tunnel; require(wgc_open(&f.values.config, &tunnel.value) == WGC_OK && wgc_close(tunnel.value) == WGC_OK &&
            wgc_close(tunnel.value) == WGC_OK, "open/double-close/release cycle"); }
        DWORD observed{}; require(GetProcessHandleCount(GetCurrentProcess(), &observed) && observed == baseline, "exact handle restoration");
    }
}
}
#if defined(WGC_CONTRACT_TEARDOWN)
#include "teardown.hpp"
#endif
extern "C" void* contract_calloc(std::size_t count, std::size_t size) {
    if (calloc_at > 0 && ++calloc_calls == calloc_at) return nullptr;
    return std::calloc(count, size);
}
extern "C" int contract_engine_fault(int stage) {
    return engine_stage == stage && ++engine_fault_calls == 1;
}
void* operator new(std::size_t size) {
#if defined(WGC_CONTRACT_TEARDOWN)
    if (deny_cleanup_new) throw std::bad_alloc{};
#endif
    if (fail_at > 0 && ++allocation_calls == fail_at) { if (allocation_kind == 1) throw std::bad_alloc{}; throw 19; }
    void* pointer = std::malloc(size ? size : 1); if (!pointer) throw std::bad_alloc{};
    if (size == sizeof(wgc::ConfigSnapshot)) for (auto& slot : snapshots) {
        void* empty{}; if (slot.compare_exchange_strong(empty, pointer)) break;
    }
    return pointer;
}
void* operator new[](std::size_t size) { return ::operator new(size); }
void operator delete(void* pointer) noexcept { checked_free(pointer); }
void operator delete(void* pointer, std::size_t) noexcept { checked_free(pointer); }
void operator delete[](void* pointer) noexcept { checked_free(pointer); }
void operator delete[](void* pointer, std::size_t) noexcept { checked_free(pointer); }
int wmain(int argc, wchar_t** argv) {
    try {
        require(argc == 3, "lifecycle case and peer executable");
        Fixture fixture(argv[2], std::wcscmp(argv[1], L"psk") == 0, std::wcscmp(argv[1], L"silent") == 0);
        if (std::wcscmp(argv[1], L"lifecycle") == 0 || std::wcscmp(argv[1], L"psk") == 0) lifecycle_case(fixture);
        else if (std::wcscmp(argv[1], L"progress") == 0) progress_case(fixture, argv[2]);
        else if (std::wcscmp(argv[1], L"stale") == 0) stale_case(fixture, argv[2]);
        else if (std::wcscmp(argv[1], L"cancel") == 0) cancel_case(fixture);
        else if (std::wcscmp(argv[1], L"faults") == 0) fault_case(fixture);
        else if (std::wcscmp(argv[1], L"c-faults") == 0) c_fault_case(fixture);
        else if (std::wcscmp(argv[1], L"wrong-key") == 0) wrong_key_case(fixture);
        else if (std::wcscmp(argv[1], L"silent") == 0) wrong_key_case(fixture, false);
        else if (std::wcscmp(argv[1], L"ownership") == 0) ownership_case(fixture);
        else if (std::wcscmp(argv[1], L"cycles") == 0) cycles_case(fixture);
#if defined(WGC_CONTRACT_TEARDOWN)
        else teardown_case(fixture, argv[1]);
#else
        else throw std::runtime_error("unknown lifecycle case");
#endif
        fixture.finish(); require(!fixture.cleanup_failure, "bounded peer shutdown");
        require(snapshots_freed > 0 && wipe_failures == 0, "owned key storage wiped before free");
        std::puts("RESULT lifecycle passed=1 failed=0 skipped=0"); return 0;
    } catch (const std::exception& error) { fail_at = 0; std::fprintf(stderr, "lifecycle contract: %s\n", error.what()); return 1; }
    catch (...) { fail_at = 0; std::fputs("lifecycle contract: contained unexpected failure\n", stderr); return 1; }
}
