// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "network.hpp"
#include "profile.h"
#include "transitions.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <cstdio>
#include <string_view>

namespace {
int input_error(const char* category) noexcept {
    std::fprintf(stderr, "portable-client input-error=%s\n", category);
    return 1;
}
}
int main(int argc, char** argv) {
    bool resolver = true, outer_lab = false;
    std::uint32_t outer_family = WGC_IPV4;
    std::string_view transition;
    std::uint32_t timeout_ms = 10000;
    std::uint32_t family = WGC_IPV4;
    std::string_view redirect, hostname = "lab.example.", request_id;
    for (int i = 1; i < argc; ++i) {
        const std::string_view option(argv[i]);
        if (option == "--no-resolver") resolver = false;
        else if (option == "--outer-lab") outer_lab = true;
        else if (option == "--outer-family" && i + 1 < argc) {
            const std::string_view value(argv[++i]);
            if (value != "4" && value != "6") return input_error("arguments");
            outer_family = value == "6" ? WGC_IPV6 : WGC_IPV4;
        }
        else if (option == "--transition" && i + 1 < argc) {
            transition = argv[++i];
            if (!portable_client::transitions::supported(transition)) return input_error("arguments");
        }
        else if (option == "--family" && i + 1 < argc) {
            const std::string_view value(argv[++i]);
            if (value != "4" && value != "6") return input_error("arguments");
            family = value == "6" ? WGC_IPV6 : WGC_IPV4;
        }
        else if (option == "--name" && i + 1 < argc) {
            hostname = argv[++i];
            if (hostname.empty() || hostname.size() > 253) return input_error("arguments");
        }
        else if (option == "--request-id" && i + 1 < argc) {
            request_id = argv[++i];
            if (request_id.size() != 32 || !std::all_of(request_id.begin(), request_id.end(), [](unsigned char c) {
                return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
            })) return input_error("arguments");
        }
        else if (option == "--redirect" && i + 1 < argc) {
            redirect = argv[++i];
            if (redirect.empty()) return input_error("arguments");
        }
        else if (option == "--timeout-ms" && i + 1 < argc) {
            const std::string_view text(argv[++i]);
            const auto parsed = std::from_chars(text.data(), text.data() + text.size(), timeout_ms);
            if (parsed.ec != std::errc{} || parsed.ptr != text.data() + text.size() || timeout_ms > 30000 || !timeout_ms) return input_error("arguments");
        } else return input_error("arguments");
    }
    if ((!transition.empty() && request_id.empty()) || ((outer_lab || outer_family != WGC_IPV4) && transition.empty())) return input_error("arguments");
    example_profile profile{};
    if (!example_load_mode(&profile, resolver, transition.empty() ? 1 : 0)) { example_wipe(&profile, sizeof(profile)); return input_error("stdin"); }
    example_select_family(&profile, family);
    if (!transition.empty()) {
        if (outer_lab || outer_family != WGC_IPV4) {
            profile.config.peer.address = {};
            profile.config.peer.address.family = outer_family;
            if (outer_family == WGC_IPV4) { profile.config.peer.address.octets[0] = 192; profile.config.peer.address.octets[2] = 2; profile.config.peer.address.octets[3] = 2; }
            else { profile.config.peer.address.octets[0] = 0xfd; profile.config.peer.address.octets[1] = 0x42; profile.config.peer.address.octets[15] = 2; }
        }
        struct Wipe { example_profile& value; ~Wipe() { example_wipe(&value, sizeof(value)); } } wipe{profile};
        return portable_client::transitions::run(profile, transition, family, request_id);
    }
    portable_client::Network network;
    auto result = network.start(profile.config);
    example_wipe(profile.private_key, sizeof(profile.private_key));
    example_wipe(profile.peer_key, sizeof(profile.peer_key));
    std::array<std::uint8_t, 4096> request{}, response{};
    for (std::size_t i = 0; i < request.size(); ++i) request[i] = static_cast<std::uint8_t>(i * 37 + 16);
    std::copy(request_id.begin(), request_id.end(), request.begin());
    const auto budget = static_cast<std::uint64_t>(timeout_ms) * 1000000;
    if (result == WGC_OK) result = network.request(hostname, family, 7007, request, response, budget);
    if (result == WGC_OK && request != response) result = WGC_INTERNAL;
    // Represents a redirect target supplied by the application's protocol parser.
    // It must cross the same boundary, including DNS and destination admission.
    if (result == WGC_OK && !redirect.empty()) {
        portable_client::Stream next;
        result = network.connect(redirect, family, 7007, budget, next);
    }
    const wgc_endpoint udp{profile.resolver.address, 7007, 0};
    std::size_t received = 0;
    if (result == WGC_OK) result = network.message(udp, std::span(request).first(32), std::span(response).first(32), received, budget);
    if (result == WGC_OK && (received != 32 || !std::equal(request.begin(), request.begin() + 32, response.begin()))) result = WGC_INTERNAL;
    const auto cleanup = network.stop();
    if (result == WGC_OK) result = cleanup;
    const char* name = nullptr;
    (void)wgc_error_name(result, &name);
    std::printf("portable-client result=%d name=%s\n", result, name ? name : "unknown");
    return result == WGC_OK ? 0 : 1;
}
