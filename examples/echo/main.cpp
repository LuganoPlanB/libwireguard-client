// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Linux standalone application. Only the installed public C API reaches the VPN.
#include "wireguard_client.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <arpa/inet.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

namespace {
void wipe(std::span<std::uint8_t> bytes) noexcept {
    volatile std::uint8_t* p = bytes.data();
    for (std::size_t i = 0; i < bytes.size(); ++i) p[i] = 0;
}
struct Bytes {
    std::vector<std::uint8_t> data;
    Bytes() = default;
    Bytes(const Bytes&) = delete;
    Bytes& operator=(const Bytes&) = delete;
    Bytes(Bytes&& other) noexcept : data(std::move(other.data)) {}
    ~Bytes() { wipe(data); }
};
struct Fd {
    int value;
    explicit Fd(int fd) : value(fd) {}
    Fd(const Fd&) = delete;
    Fd& operator=(const Fd&) = delete;
    ~Fd() { if (value >= 0) ::close(value); }
};
Bytes protected_read(const char* path, std::size_t maximum) {
    Fd fd(::open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    struct stat st{};
    if (fd.value < 0 || ::fstat(fd.value, &st) != 0 || !S_ISREG(st.st_mode) ||
        (st.st_mode & 0077) != 0 || st.st_uid != ::geteuid() || st.st_size <= 0 ||
        static_cast<std::uint64_t>(st.st_size) > maximum)
        throw std::runtime_error("protected input unavailable or unsafe");
    Bytes result;
    result.data.resize(static_cast<std::size_t>(st.st_size));
    std::size_t at = 0;
    while (at < result.data.size()) {
        const auto n = ::read(fd.value, result.data.data() + at, result.data.size() - at);
        if (n <= 0) throw std::runtime_error("protected input read failed");
        at += static_cast<std::size_t>(n);
    }
    return result;
}
std::uint32_t number(std::string_view text, std::uint32_t maximum) {
    std::uint32_t value{};
    const auto parsed = std::from_chars(text.data(), text.data() + text.size(), value);
    if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || value > maximum)
        throw std::runtime_error("invalid numeric input");
    return value;
}
wgc_address address(std::string_view text, bool outer = false) {
    if (text.empty() || text.size() >= INET6_ADDRSTRLEN)
        throw std::runtime_error("invalid numeric address");
    std::array<char, INET6_ADDRSTRLEN> terminated{};
    std::copy(text.begin(), text.end(), terminated.begin());
    wgc_address result{};
    if (::inet_pton(AF_INET, terminated.data(), result.octets) == 1) result.family = WGC_IPV4;
    else if (outer && ::inet_pton(AF_INET6, terminated.data(), result.octets) == 1) result.family = WGC_IPV6;
    else throw std::runtime_error("invalid numeric address");
    return result;
}
void key(std::string_view text, std::span<std::uint8_t, 32> output) {
    if (text.size() != output.size() * 2) throw std::runtime_error("invalid key encoding");
    auto nibble = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a') + 10;
        if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A') + 10;
        throw std::runtime_error("invalid key encoding");
    };
    for (std::size_t i = 0; i < output.size(); ++i)
        output[i] = static_cast<std::uint8_t>((nibble(text[i * 2]) << 4) | nibble(text[i * 2 + 1]));
}
struct Input {
    std::array<std::uint8_t, 32> private_key{}, peer_key{}, psk{};
    wgc_address local{};
    std::vector<wgc_prefix> prefixes;
    wgc_endpoint peer{}, service{};
    std::uint32_t mtu{};
    bool has_psk{};
    Input() = default;
    Input(const Input&) = delete;
    Input& operator=(const Input&) = delete;
    ~Input() { wipe(private_key); wipe(peer_key); wipe(psk); }
};
void parse(Bytes& bytes, Input& input) {
    if (std::find(bytes.data.begin(), bytes.data.end(), std::uint8_t{0}) != bytes.data.end())
        throw std::runtime_error("NUL in configuration");
    std::string_view rest(reinterpret_cast<const char*>(bytes.data.data()), bytes.data.size());
    auto line = [&rest]() {
        const auto end = rest.find('\n');
        if (end == std::string_view::npos) throw std::runtime_error("incomplete configuration");
        const auto value = rest.substr(0, end);
        rest.remove_prefix(end + 1);
        return value;
    };
    if (line() != "WGC_ECHO_V1") throw std::runtime_error("unsupported input format");
    std::array<bool, 10> seen{};
    while (!rest.empty()) {
        const auto entry = line();
        const auto equal = entry.find('=');
        if (equal == std::string_view::npos) throw std::runtime_error("invalid configuration field");
        const auto name = entry.substr(0, equal), value = entry.substr(equal + 1);
        std::size_t index = seen.size();
        if (name == "private_key") { index = 0; key(value, input.private_key); }
        else if (name == "peer_key") { index = 1; key(value, input.peer_key); }
        else if (name == "preshared_key") {
            index = 2; input.has_psk = value != "-";
            if (input.has_psk) key(value, input.psk);
        } else if (name == "outer_address") { index = 3; input.peer.address = address(value, true); }
        else if (name == "outer_port") { index = 4; input.peer.port = static_cast<std::uint16_t>(number(value, 65535)); }
        else if (name == "local_address") { index = 5; input.local = address(value); }
        else if (name == "service_address") { index = 6; input.service.address = address(value); }
        else if (name == "service_port") { index = 7; input.service.port = static_cast<std::uint16_t>(number(value, 65535)); }
        else if (name == "mtu") { index = 8; input.mtu = number(value, 1420); }
        else if (name == "allowed_prefix") {
            if (input.prefixes.size() == 256) throw std::runtime_error("too many routes");
            const auto slash = value.find('/');
            if (slash == std::string_view::npos) throw std::runtime_error("invalid route");
            input.prefixes.push_back({address(value.substr(0, slash)), number(value.substr(slash + 1), 32)});
            seen[9] = true;
            continue;
        }
        if (index == seen.size() || seen[index]) throw std::runtime_error("unknown or repeated configuration field");
        seen[index] = true;
    }
    if (std::find(seen.begin(), seen.end(), false) != seen.end()) throw std::runtime_error("missing configuration field");
    wipe(bytes.data);
}
using Clock = std::chrono::steady_clock;
std::uint64_t remaining(Clock::time_point deadline) {
    const auto now = Clock::now();
    if (now >= deadline) return 0;
    return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count());
}
struct TunnelDelete { void operator()(wgc_tunnel* p) const noexcept { wgc_release(p); } };
struct StreamDelete { void operator()(wgc_stream* p) const noexcept { wgc_stream_release(p); } };
int run(const char* config_path, const char* payload_path, std::uint32_t timeout_ms, std::uint32_t observe_ms) {
    auto bytes = protected_read(config_path, 8192);
    Input input;
    parse(bytes, input);
    auto payload = protected_read(payload_path, 65536);
    wgc_config config{};
    config.size = sizeof(config); config.version = WGC_ABI_VERSION;
    config.private_key = input.private_key.data(); config.private_key_size = input.private_key.size();
    config.peer_key = input.peer_key.data(); config.peer_key_size = input.peer_key.size();
    if (input.has_psk) { config.preshared_key = input.psk.data(); config.preshared_key_size = input.psk.size(); }
    config.local_addresses = &input.local; config.local_address_count = 1;
    config.allowed_prefixes = input.prefixes.data(); config.allowed_prefix_count = static_cast<std::uint32_t>(input.prefixes.size());
    config.peer = input.peer; config.mtu = input.mtu;
    wgc_tunnel* raw_tunnel = nullptr;
    wgc_error result = wgc_open(&config, &raw_tunnel);
    std::unique_ptr<wgc_tunnel, TunnelDelete> tunnel(raw_tunnel);
    wipe(input.private_key); wipe(input.peer_key); wipe(input.psk);
    const char* stage = "open";
    std::size_t written = 0, received = 0;
    wgc_tunnel_status status{}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
    const auto started = Clock::now();
    if (result == WGC_OK) {
        std::printf("{\"event\":\"opened\",\"pid\":%ld}\n", static_cast<long>(::getpid()));
        std::fflush(stdout);
        if (observe_ms) std::this_thread::sleep_for(std::chrono::milliseconds(observe_ms));
        const auto deadline = Clock::now() + std::chrono::milliseconds(timeout_ms);
        wgc_stream* raw_stream = nullptr;
        stage = "dial";
        result = wgc_dial(tunnel.get(), &input.service, remaining(deadline), &raw_stream);
        std::unique_ptr<wgc_stream, StreamDelete> stream(raw_stream);
        stage = result == WGC_OK ? "write" : stage;
        while (result == WGC_OK && written < payload.data.size()) {
            std::size_t count{};
            result = wgc_write(stream.get(), payload.data.data() + written, payload.data.size() - written, &count, remaining(deadline));
            if (result == WGC_OK && count == 0) result = WGC_INTERNAL;
            written += count;
        }
        std::vector<std::uint8_t> echoed(payload.data.size());
        stage = result == WGC_OK ? "read" : stage;
        while (result == WGC_OK && received < echoed.size()) {
            std::size_t count{};
            result = wgc_read(stream.get(), echoed.data() + received, echoed.size() - received, &count, remaining(deadline));
            if (result == WGC_OK && count == 0) result = WGC_INTERNAL;
            received += count;
        }
        if (result == WGC_OK && echoed != payload.data) { stage = "compare"; result = WGC_INTERNAL; }
        wipe(echoed);
        const auto observed = wgc_status(tunnel.get(), &status);
        if (result == WGC_OK && observed != WGC_OK) result = observed;
        if (result == WGC_OK && (!status.authenticated || !status.transmitted_bytes || !status.received_bytes)) {
            stage = "status"; result = WGC_INTERNAL;
        }
        stream.reset();
        const auto closed = wgc_close(tunnel.get());
        if (result == WGC_OK && closed != WGC_OK) { stage = "close"; result = closed; }
    }
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - started).count();
    std::printf("{\"event\":\"result\",\"error\":%d,\"stage\":\"%s\",\"written\":%zu,\"received\":%zu,\"authenticated\":%u,\"tx\":%llu,\"rx\":%llu,\"elapsed_ms\":%lld}\n",
                result, stage, written, received, status.authenticated,
                static_cast<unsigned long long>(status.transmitted_bytes),
                static_cast<unsigned long long>(status.received_bytes), static_cast<long long>(elapsed));
    return result == WGC_OK ? 0 : (result == WGC_TIMEOUT ? 2 : 1);
}
} // namespace
int main(int argc, char** argv) {
    try {
        const char* config = nullptr; const char* payload = nullptr;
        std::uint32_t timeout_ms = 3000, observe_ms = 0;
        for (int i = 1; i < argc; ++i) {
            const std::string_view option(argv[i]);
            if (i + 1 == argc) throw std::runtime_error("missing option value");
            const auto* value = argv[++i];
            if (option == "--config" && !config) config = value;
            else if (option == "--payload" && !payload) payload = value;
            else if (option == "--timeout-ms") timeout_ms = number(value, 30000);
            else if (option == "--observe-ms") observe_ms = number(value, 1000);
            else throw std::runtime_error("invalid option");
        }
        if (!config || !payload || !timeout_ms || ::geteuid() == 0) throw std::runtime_error("invalid invocation");
        return run(config, payload, timeout_ms, observe_ms);
    } catch (...) {
        std::fputs("{\"event\":\"input-error\",\"error\":1}\n", stderr);
        return 1;
    }
}
