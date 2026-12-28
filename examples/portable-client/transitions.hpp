// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_EXAMPLE_TRANSITIONS_HPP
#define WGC_EXAMPLE_TRANSITIONS_HPP
#include "network.hpp"
#include "profile.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>
namespace portable_client::transitions {
using Clock = std::chrono::steady_clock;
inline bool supported(std::string_view value) {
    constexpr std::array names{"invalid-config", "missing-route", "wrong-keys", "dns-failure", "denied-records", "peer-outage", "interface-change", "ipv6-failure", "suspend-resume", "rekey", "saturation", "cancel-close", "restart"};
    for (const auto* item : names) if (value == item) return true;
    return false;
}
struct Session {
    Tunnel tunnel;
    unsigned generation = 0;
    Clock::time_point began = Clock::now();
    void event(const char* phase, wgc_error result, std::size_t count = 0) {
        wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
        if (tunnel) (void)wgc_status(tunnel.get(), &status);
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - began).count();
        std::printf("TRANSITION={\"phase\":\"%s\",\"result\":%d,\"count\":%zu,\"generation\":%u,\"state\":%u,\"authenticated\":%u,\"terminalError\":%d,\"elapsedNs\":%lld}\n", phase, result, count, generation, status.state, status.authenticated, status.terminal_error, static_cast<long long>(elapsed));
        std::fflush(stdout);
    }
    bool gate(const char* phase, const char* expected = "continue\n") {
        event(phase, WGC_OK); char input[32]{};
        return std::fgets(input, sizeof(input), stdin) && std::strcmp(input, expected) == 0;
    }
    wgc_error start(const wgc_config& config) {
        wgc_tunnel* value = nullptr; const auto result = wgc_open(&config, &value);
        tunnel.reset(value); ++generation; event("opened", result); return result;
    }
    wgc_error finish(bool expected_transport_fault = false) {
        const auto result = tunnel ? wgc_close(tunnel.get()) : WGC_OK;
        wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
        if (tunnel) (void)wgc_status(tunnel.get(), &status);
        event("closed", result); tunnel.reset();
        return expected_transport_fault && result == WGC_INTERNAL && status.state == WGC_STATE_CLOSED && status.terminal_error == result ? WGC_OK : result;
    }
};
inline std::string marker(std::string_view identity, unsigned number) {
    char suffix[9]{}; std::snprintf(suffix, sizeof(suffix), "%08x", number);
    return std::string(identity.substr(0, 24)) + suffix;
}
inline std::string name(std::string_view identity, unsigned number, std::string_view kind = "good") {
    return "egress-" + marker(identity, number) + "." + std::string(kind) + ".dns.example.test";
}
inline wgc_error udp(Session& session, const example_profile& profile, std::string_view identity, unsigned number, std::uint64_t timeout) {
    const wgc_endpoint endpoint{profile.resolver.address, 7007, 0}; wgc_datagram* value = nullptr;
    auto result = wgc_udp_open(session.tunnel.get(), &endpoint, &value); Datagram flow(value);
    const auto request = marker(identity, number);
    std::array<char, 32> response{}; std::size_t count = 0; wgc_endpoint source{};
    if (result == WGC_OK) result = wgc_udp_send(flow.get(), request.data(), request.size(), timeout);
    if (result == WGC_OK) result = wgc_udp_recv(flow.get(), response.data(), response.size(), &count, &source, timeout);
    if (result == WGC_OK && (count != request.size() || std::memcmp(response.data(), request.data(), count))) result = WGC_INTERNAL;
    session.event("udp", result, number); return result;
}
inline wgc_error dial(Session& session, std::string_view identity, unsigned number, std::uint32_t family, Stream& stream, std::string_view kind = "good") {
    const auto host = name(identity, number, kind); wgc_stream* value = nullptr;
    const auto result = wgc_dial_hostname(session.tunnel.get(), host.data(), host.size(), family, 7007, UINT64_C(700000000), &value);
    stream.reset(value); session.event("dial", result, number); return result;
}
inline wgc_error transfer(Session& session, Stream& stream, std::string_view identity, unsigned number) {
    std::array<unsigned char, 4096> request{}, response{};
    for (std::size_t index = 0; index < request.size(); ++index) request[index] = static_cast<unsigned char>(index * 37 + 16);
    const auto id = marker(identity, number); std::memcpy(request.data(), id.data(), id.size());
    std::size_t sent = 0, received = 0;
    while (sent < request.size()) {
        std::size_t count = 0; const auto result = wgc_write(stream.get(), request.data() + sent, request.size() - sent, &count, UINT64_C(700000000));
        if (result != WGC_OK || !count) return result == WGC_OK ? WGC_INTERNAL : result;
        sent += count;
    }
    while (received < response.size()) {
        std::size_t count = 0; const auto result = wgc_read(stream.get(), response.data() + received, response.size() - received, &count, UINT64_C(700000000));
        if (result != WGC_OK || !count) return result == WGC_OK ? WGC_INTERNAL : result;
        received += count;
    }
    const auto result = request == response ? WGC_OK : WGC_INTERNAL;
    session.event("transfer", result, number); return result;
}
inline int run(example_profile& profile, std::string_view scenario, std::uint32_t family, std::string_view identity) {
    Session session; bool valid = true;
    if (scenario == "invalid-config") {
        profile.config.mtu = 0; const auto validated = wgc_config_validate(&profile.config);
        const auto opened = session.start(profile.config); session.event("invalid", validated);
        valid = validated == WGC_INVALID && opened == WGC_INVALID && !session.tunnel;
    } else {
        if (scenario == "wrong-keys") profile.private_key[15] ^= 1;
        valid = session.start(profile.config) == WGC_OK;
        if (!valid) return 1;
        if (scenario == "missing-route") {
            wgc_endpoint absent{}; absent.port = 7007; absent.address.family = family;
            if (family == WGC_IPV4) { absent.address.octets[0] = 203; absent.address.octets[2] = 113; absent.address.octets[3] = 8; }
            else { absent.address.octets[0] = 0x20; absent.address.octets[1] = 1; absent.address.octets[2] = 0x0d; absent.address.octets[3] = 0xb8; absent.address.octets[15] = 8; }
            wgc_stream* value = nullptr;
            const auto result = wgc_dial(session.tunnel.get(), &absent, UINT64_C(700000000), &value);
            Stream denied(value); session.event("missing-route", result); valid = result == WGC_DENIED && !denied;
        } else if (scenario == "wrong-keys" || scenario == "dns-failure" || scenario == "denied-records") {
            for (unsigned attempt = 0; attempt < 2; ++attempt) {
                Stream stream; const auto kind = scenario == "dns-failure" ? "nx" : scenario == "denied-records" ? "denied" : "good";
                const auto result = dial(session, identity, attempt, family, stream, kind);
                valid &= result == (scenario == "wrong-keys" ? WGC_TIMEOUT : scenario == "dns-failure" ? WGC_DNS : WGC_DENIED) && !stream;
            }
        } else if (scenario == "peer-outage") {
            Stream stream; valid = dial(session, identity, 0, family, stream) == WGC_OK && transfer(session, stream, identity, 0) == WGC_OK;
            if (!valid || !session.gate("outage-ready")) return 1;
            std::array<char, 32> bytes{}; const auto interrupted = marker(identity, 1); std::memcpy(bytes.data(), interrupted.data(), bytes.size()); std::size_t count = 0;
            const auto written = wgc_write(stream.get(), bytes.data(), bytes.size(), &count, UINT64_C(700000000));
            const auto failed = written == WGC_OK ? wgc_read(stream.get(), bytes.data(), bytes.size(), &count, UINT64_C(700000000)) : written;
            session.event("outage-error", failed); valid &= failed != WGC_OK;
            stream.reset(); valid &= session.finish(true) == WGC_OK;
            if (!session.gate("restart-ready")) return 1;
            valid &= session.start(profile.config) == WGC_OK && udp(session, profile, identity, 2, UINT64_C(700000000)) == WGC_OK;
        } else if (scenario == "interface-change" || scenario == "ipv6-failure") {
            valid = udp(session, profile, identity, 0, UINT64_C(700000000)) == WGC_OK;
            if (!valid || !session.gate("link-down-ready")) return 1;
            const auto result = udp(session, profile, identity, 1, UINT64_C(700000000));
            session.event("link-error", result); valid &= result != WGC_OK;
            valid &= session.finish(true) == WGC_OK;
            if (!session.gate("link-up-ready")) return 1;
            valid &= session.start(profile.config) == WGC_OK && udp(session, profile, identity, 2, UINT64_C(700000000)) == WGC_OK;
        } else if (scenario == "suspend-resume") {
            valid = udp(session, profile, identity, 0, UINT64_C(700000000)) == WGC_OK;
            if (!valid || !session.gate("suspend-ready")) return 1;
            valid &= udp(session, profile, identity, 1, UINT64_C(700000000)) == WGC_OK;
        } else if (scenario == "rekey") {
            const auto began = Clock::now();
            for (unsigned number = 0; number <= 130; ++number) {
                std::this_thread::sleep_until(began + std::chrono::seconds(number));
                if (udp(session, profile, identity, number, UINT64_C(700000000)) != WGC_OK) { valid = false; break; }
            }
            session.event("rekey-complete", valid ? WGC_OK : WGC_INTERNAL, 131);
        } else if (scenario == "saturation") {
            valid = udp(session, profile, identity, 0, UINT64_C(700000000)) == WGC_OK;
            std::vector<Datagram> flows; flows.reserve(256);
            const wgc_endpoint endpoint{profile.resolver.address, 7007, 0}; wgc_error result = WGC_OK;
            while (flows.size() < 256 && result == WGC_OK) {
                wgc_datagram* value = nullptr; result = wgc_udp_open(session.tunnel.get(), &endpoint, &value);
                if (result == WGC_OK) flows.emplace_back(value);
                else if (value) { Datagram invalid(value); valid = false; }
            }
            session.event("saturation", result, flows.size());
            valid &= !flows.empty() && flows.size() < 256 && result == WGC_RESOURCE;
            flows.clear(); valid &= udp(session, profile, identity, 1, UINT64_C(700000000)) == WGC_OK;
        } else if (scenario == "cancel-close") {
            bool overlap_seen = false;
            const auto tick = [&] { return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - session.began).count(); };
            for (unsigned attempt = 0; attempt < 16 && !overlap_seen; ++attempt) {
                valid &= udp(session, profile, identity, attempt, UINT64_C(700000000)) == WGC_OK;
                const wgc_endpoint endpoint{profile.resolver.address, 7007, 0}; wgc_datagram* value = nullptr;
                valid &= wgc_udp_open(session.tunnel.get(), &endpoint, &value) == WGC_OK;
                Datagram flow(value);
                std::atomic<long long> read_begin{0}, read_end{0}, close_begin{0}, close_end{0};
                wgc_error read_result = WGC_INTERNAL, close_result = WGC_INTERNAL;
                std::thread reader([&] { std::array<char, 32> data{}; std::size_t count = 0; wgc_endpoint source{}; read_begin.store(tick()); read_result = wgc_udp_recv(flow.get(), data.data(), data.size(), &count, &source, UINT64_C(10000000000)); read_end.store(tick()); });
                while (!read_begin.load()) std::this_thread::yield();
                std::thread closer([&] { close_begin.store(tick()); close_result = wgc_close(session.tunnel.get()); close_end.store(tick()); });
                while (!close_begin.load()) std::this_thread::yield();
                const auto cancel_begin = tick(); const auto canceled = wgc_cancel(session.tunnel.get()); const auto cancel_end = tick();
                reader.join(); closer.join();
                overlap_seen = read_begin.load() <= close_begin.load() && close_begin.load() < read_end.load() && close_begin.load() < cancel_end && cancel_begin < close_end.load();
                std::printf("TRANSITION={\"phase\":\"cancel-intervals\",\"result\":0,\"count\":%u,\"generation\":%u,\"state\":0,\"authenticated\":0,\"terminalError\":0,\"elapsedNs\":%lld,\"readBeginNs\":%lld,\"readEndNs\":%lld,\"closeBeginNs\":%lld,\"closeEndNs\":%lld,\"cancelBeginNs\":%lld,\"cancelEndNs\":%lld}\n", overlap_seen ? 1U : 0U, session.generation, static_cast<long long>(tick()), read_begin.load(), read_end.load(), close_begin.load(), close_end.load(), static_cast<long long>(cancel_begin), static_cast<long long>(cancel_end));
                std::fflush(stdout);
                session.event("cancel-in-close", canceled, overlap_seen ? 1 : 0); session.event("canceled-read", read_result);
                valid &= close_result == WGC_OK && (canceled == WGC_OK || canceled == WGC_CLOSED) && (read_result == WGC_CANCELED || read_result == WGC_CLOSED);
                flow.reset(); valid &= session.finish() == WGC_OK;
                if (!overlap_seen) valid &= session.start(profile.config) == WGC_OK;
            }
            valid &= overlap_seen;
        } else if (scenario == "restart") {
            valid = udp(session, profile, identity, 0, UINT64_C(700000000)) == WGC_OK;
            valid &= session.finish() == WGC_OK; std::this_thread::sleep_for(std::chrono::milliseconds(300));
            valid &= session.start(profile.config) == WGC_OK && udp(session, profile, identity, 1, UINT64_C(700000000)) == WGC_OK;
        }
        valid &= session.finish() == WGC_OK;
    }
    valid &= session.gate("finish-ready", "finish\n");
    valid &= std::fgetc(stdin) == EOF && !std::ferror(stdin);
    session.event("complete", valid ? WGC_OK : WGC_INTERNAL); return valid ? 0 : 1;
}
}
#endif
