// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include <netdb.h>
int main() {
    addrinfo hints{}; hints.ai_flags = AI_NUMERICHOST;
    addrinfo* result = nullptr;
    const auto error = getaddrinfo("127.0.0.1", nullptr, &hints, &result);
    if (result) freeaddrinfo(result);
    return error == EAI_FAIL ? 0 : 1;
}
