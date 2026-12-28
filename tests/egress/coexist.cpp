// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Explicit test-only integration boundary: an unrelated direct socket stays live.
#include "network.hpp"
#include "profile.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <string>
#include <string_view>

namespace {
class Socket {
    int value_;
public:
    explicit Socket(int value) : value_(value) {}
    ~Socket() { if (value_ >= 0) ::close(value_); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    int get() const { return value_; }
};
}
int main(int argc, char** argv) {
    if (argc != 2 || ::getuid() == 0) return 1;
    const std::string_view id(argv[1]);
    if (id.size() != 32 || !std::all_of(id.begin(), id.end(), [](unsigned char c) {
        return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
    })) return 1;
    example_profile profile{};
    if (!example_load(&profile, 1)) { example_wipe(&profile, sizeof(profile)); return 1; }
    example_select_family(&profile, WGC_IPV6);
    portable_client::Network network;
    auto result = network.start(profile.config);
    example_wipe(profile.private_key, sizeof(profile.private_key));
    example_wipe(profile.peer_key, sizeof(profile.peer_key));
    Socket direct(::socket(AF_INET, SOCK_DGRAM, 0));
    sockaddr_in destination{};
    destination.sin_family = AF_INET; destination.sin_port = htons(31001);
    destination.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (direct.get() < 0 || ::connect(direct.get(), reinterpret_cast<sockaddr*>(&destination), sizeof(destination)) != 0) return 1;
    const auto before = std::string("coexist-direct-") + std::string(id) + "-before";
    const auto after = std::string("coexist-direct-") + std::string(id) + "-after";
    if (::send(direct.get(), before.data(), before.size(), 0) != static_cast<ssize_t>(before.size())) return 1;
    std::array<std::uint8_t, 4096> request{}, response{};
    for (std::size_t i = 0; i < request.size(); ++i) request[i] = static_cast<std::uint8_t>(i * 37 + 29);
    std::copy(id.begin(), id.end(), request.begin());
    const auto name = std::string("egress-") + std::string(id) + ".good.dns.example.test";
    if (result == WGC_OK) result = network.request(name, WGC_IPV6, 7007, request, response, UINT64_C(10000000000));
    if (result == WGC_OK && request != response) result = WGC_INTERNAL;
    const auto closed = network.stop();
    if (result == WGC_OK) result = closed;
    if (::send(direct.get(), after.data(), after.size(), 0) != static_cast<ssize_t>(after.size())) return 1;
    std::printf("coexist result=%d\n", result);
    return result == WGC_OK ? 0 : 1;
}
