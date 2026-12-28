// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "smoke.h"

#include <array>
#include <cstdio>
#include <span>
#include <thread>
#include <utility>

#include <netinet/in.h>
#include <sodium.h>
#include <sys/socket.h>
#include <unistd.h>

namespace {
class Socket {
public:
    explicit Socket(int fd) noexcept : fd_(fd) {}
    ~Socket() { if (fd_ >= 0) ::close(fd_); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    Socket(Socket&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
    Socket& operator=(Socket&&) = delete;
    int get() const noexcept { return fd_; }
    int close() noexcept { return ::close(std::exchange(fd_, -1)); }
private:
    int fd_;
};
}

extern "C" int wgc_preflight_smoke(void)
{
    try {
        if (sodium_init() < 0) return 1;
        std::array<int, 1> values{0};
        std::span<int> view(values);
        std::thread worker([view] { view.front() = 20; });
        worker.join();
        if (values.front() != 20) return 2;

        Socket udp(::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0));
        if (udp.get() < 0) { std::perror("socket"); return 3; }
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = 0;
        if (::bind(udp.get(), reinterpret_cast<const sockaddr*>(&address),
                   sizeof(address)) != 0) { std::perror("bind"); return 4; }
        if (udp.close() != 0) { std::perror("close"); return 5; }
        std::printf("C ABI, C++20 worker, static sodium %s, IPv4 UDP bind/close: OK\n",
                    sodium_version_string());
        return 0;
    } catch (...) {
        return 6;
    }
}
