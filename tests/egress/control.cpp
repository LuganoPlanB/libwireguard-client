// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Intentionally direct test-only traffic. Run exclusively inside the offline guest.
#include <arpa/inet.h>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace {
class Socket {
public:
    explicit Socket(int value) : value_(value) {}
    ~Socket() { if (value_ >= 0) ::close(value_); }
    Socket(const Socket&) = delete;
    Socket& operator=(const Socket&) = delete;
    int get() const { return value_; }
private:
    int value_;
};
int traffic(const char* mode, const char* target, const char* marker) {
    const bool ipv6 = std::strchr(target, ':') != nullptr;
    const bool tcp = std::strcmp(mode, "tcp") == 0 || std::strcmp(mode, "failed") == 0;
    const bool failed = std::strcmp(mode, "failed") == 0;
    const bool offport = std::strcmp(mode, "offport") == 0;
    const unsigned short port = failed ? 31999 : (offport ? 31005 : (tcp ? 31003 : 31001));
    Socket socket(::socket(ipv6 ? AF_INET6 : AF_INET, tcp ? SOCK_STREAM : SOCK_DGRAM, 0));
    if (socket.get() < 0) return 2;
    timeval timeout{2, 0};
    if (::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) return 3;
    sockaddr_storage storage{};
    socklen_t length{};
    if (ipv6) {
        auto* address = reinterpret_cast<sockaddr_in6*>(&storage);
        address->sin6_family = AF_INET6; address->sin6_port = htons(port);
        if (::inet_pton(AF_INET6, target, &address->sin6_addr) != 1) return 4;
        length = sizeof(*address);
    } else {
        auto* address = reinterpret_cast<sockaddr_in*>(&storage);
        address->sin_family = AF_INET; address->sin_port = htons(port);
        if (::inet_pton(AF_INET, target, &address->sin_addr) != 1) return 4;
        length = sizeof(*address);
    }
    if (::connect(socket.get(), reinterpret_cast<sockaddr*>(&storage), length) != 0)
        return failed && errno == ECONNREFUSED ? 0 : 5;
    if (failed) return 6;
    const auto size = std::strlen(marker);
    return ::send(socket.get(), marker, size, MSG_NOSIGNAL) == static_cast<ssize_t>(size) ? 0 : 7;
}
}
int main(int argc, char** argv) {
    if (argc != 4 || ::getuid() == 0 || ::geteuid() == 0) return 10;
    if (std::strcmp(argv[2], "127.0.0.1") != 0 && std::strcmp(argv[2], "::1") != 0 &&
        std::strcmp(argv[2], "192.0.2.2") != 0 && std::strcmp(argv[2], "fd42::2") != 0) return 18;
    // Guest-only attestation, with no process environment or payload output.
    char capabilities[17]{};
    FILE* status = std::fopen("/proc/self/status", "r");
    if (!status) return 11;
    char line[256];
    while (std::fgets(line, sizeof(line), status))
        if (std::strncmp(line, "CapEff:", 7) == 0 && std::sscanf(line + 7, "%16s", capabilities) != 1) return 12;
    std::fclose(status);
    if (std::strcmp(capabilities, "0000000000000000") != 0) return 13;
    std::printf("client pid=%ld uid=%ld caps=%s\n", static_cast<long>(::getpid()), static_cast<long>(::getuid()), capabilities);
    std::fflush(stdout);
    if (std::strcmp(argv[1], "lookup") == 0) {
        addrinfo hints{}; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM;
        addrinfo* result = nullptr;
        const int error = ::getaddrinfo(argv[3], nullptr, &hints, &result);
        if (result) ::freeaddrinfo(result);
        return error == EAI_NONAME ? 0 : 14;
    }
    if (std::strcmp(argv[1], "child") == 0) {
        const pid_t child = ::fork();
        if (child < 0) return 15;
        if (child == 0) ::_exit(traffic("udp", argv[2], argv[3]));
        int status_value = 0;
        if (::waitpid(child, &status_value, 0) != child) return 16;
        return WIFEXITED(status_value) ? WEXITSTATUS(status_value) : 17;
    }
    return traffic(argv[1], argv[2], argv[3]);
}
