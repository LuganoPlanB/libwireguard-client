#include "network.hpp"
#include "profile.h"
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
    bool resolver = true;
    std::uint32_t timeout_ms = 10000;
    std::string_view redirect;
    for (int i = 1; i < argc; ++i) {
        const std::string_view option(argv[i]);
        if (option == "--no-resolver") resolver = false;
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
    example_profile profile{};
    if (!example_load(&profile, resolver)) { example_wipe(&profile, sizeof(profile)); return input_error("stdin"); }
    portable_client::Network network;
    auto result = network.start(profile.config);
    example_wipe(profile.private_key, sizeof(profile.private_key));
    example_wipe(profile.peer_key, sizeof(profile.peer_key));
    std::array<std::uint8_t, 4096> request{}, response{};
    for (std::size_t i = 0; i < request.size(); ++i) request[i] = static_cast<std::uint8_t>(i * 37 + 16);
    const auto budget = static_cast<std::uint64_t>(timeout_ms) * 1000000;
    if (result == WGC_OK) result = network.request("lab.example.", WGC_IPV4, 7007, request, response, budget);
    if (result == WGC_OK && request != response) result = WGC_INTERNAL;
    // Represents a redirect target supplied by the application's protocol parser.
    // It must cross the same boundary, including DNS and destination admission.
    if (result == WGC_OK && !redirect.empty()) {
        portable_client::Stream next;
        result = network.connect(redirect, WGC_IPV4, 7007, budget, next);
    }
    const wgc_endpoint udp{{WGC_IPV4, {10, 77, 0, 1}}, 7007, 0};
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
