// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Test-only resolver observation for the entire client process, including its
// shared TLS dependencies. Never linked into the archive or example targets.
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <netdb.h>
namespace {
std::atomic<unsigned> calls{};
struct Report {
    ~Report() {
        const char* path = std::getenv("WGC_TLS_LOOKUP_REPORT");
        if (!path) return;
        if (auto* file = std::fopen(path, "w")) {
            std::fprintf(file, "{\"calls\":%u}\n", calls.load());
            std::fclose(file);
        }
    }
} report;
}
extern "C" int getaddrinfo(const char*, const char*, const addrinfo*, addrinfo** out) {
    ++calls; if (out) *out = nullptr; return EAI_FAIL;
}
extern "C" hostent* gethostbyname(const char*) { ++calls; return nullptr; }
extern "C" hostent* gethostbyname2(const char*, int) { ++calls; return nullptr; }
extern "C" int getnameinfo(const sockaddr*, socklen_t, char*, socklen_t, char*, socklen_t, int) {
    ++calls; return EAI_FAIL;
}
