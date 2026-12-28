// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

// Optional OpenSSL consumer. TLS has memory BIOs only; encrypted bytes cross
// the same application boundary as every other request.
#include "network.hpp"
#include "profile.h"
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdio>
#include <memory>
#include <string>
#include <string_view>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

namespace {
struct ContextRelease { void operator()(SSL_CTX* p) const noexcept { SSL_CTX_free(p); } };
struct SessionRelease { void operator()(SSL* p) const noexcept { SSL_free(p); } };
using Context = std::unique_ptr<SSL_CTX, ContextRelease>;
using Session = std::unique_ptr<SSL, SessionRelease>;
class Budget {
    std::chrono::steady_clock::time_point started_ = std::chrono::steady_clock::now();
    std::uint64_t duration_;
public:
    explicit Budget(std::uint32_t milliseconds) : duration_(std::uint64_t(milliseconds) * 1000000) {}
    std::uint64_t remaining() const noexcept {
        const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(std::chrono::steady_clock::now() - started_).count();
        const auto used = elapsed > 0 ? static_cast<std::uint64_t>(elapsed) : 0;
        return used < duration_ ? duration_ - used : 0;
    }
};
struct Result {
    const char* stage = "input";
    unsigned verified = 0, redirects = 0;
    std::size_t body = 0, reads = 0, writes = 0, max_read = 0, max_write = 0;
};
bool host_valid(std::string_view host) {
    return !host.empty() && host.size() <= 253 && std::all_of(host.begin(), host.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-';
    });
}
bool path_valid(std::string_view path) {
    return !path.empty() && path.front() == '/' && path.size() <= 128 && std::all_of(path.begin(), path.end(), [](unsigned char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '/' || c == '-' || c == '_' || c == '.';
    });
}
bool number(std::string_view text, std::uint32_t maximum, std::uint32_t& out) {
    auto parsed = std::from_chars(text.data(), text.data() + text.size(), out);
    return parsed.ec == std::errc{} && parsed.ptr == text.data() + text.size() && out > 0 && out <= maximum;
}
struct URL { std::string host = "lab.example", path = "/ok"; std::uint16_t port = 7009; std::uint32_t family = WGC_IPV4; };
bool redirect_url(std::string_view location, URL& out) {
    constexpr std::string_view scheme = "https://";
    if (!location.starts_with(scheme)) return false;
    location.remove_prefix(scheme.size());
    const auto slash = location.find('/');
    if (slash == std::string_view::npos) return false;
    auto authority = location.substr(0, slash);
    const auto colon = authority.find(':');
    std::uint32_t port = 443;
    const auto host = authority.substr(0, colon);
    if (colon != std::string_view::npos && !number(authority.substr(colon + 1), 65535, port)) return false;
    if (!host_valid(host) || !path_valid(location.substr(slash))) return false;
    out = {std::string(host), std::string(location.substr(slash)), static_cast<std::uint16_t>(port), out.family};
    return true;
}
class TLS {
    Session ssl_;
    portable_client::Stream stream_;
    Budget& budget_;
    Result& result_;
    std::size_t chunk_;
    wgc_error flush(std::size_t& total) {
        total = 0;
        std::array<std::uint8_t, 4096> bytes{};
        BIO* output = SSL_get_wbio(ssl_.get());
        while (BIO_ctrl_pending(output)) {
            const auto size = BIO_read(output, bytes.data(), static_cast<int>(chunk_));
            if (size <= 0) return WGC_INTERNAL;
            std::size_t at = 0;
            while (at < static_cast<std::size_t>(size)) {
                std::size_t count = 0;
                auto error = wgc_write(stream_.get(), bytes.data() + at, static_cast<std::size_t>(size) - at, &count, budget_.remaining());
                if (error != WGC_OK) return error;
                if (!count || count > static_cast<std::size_t>(size) - at) return WGC_INTERNAL;
                at += count; total += count; ++result_.writes;
                result_.max_write = std::max(result_.max_write, count);
            }
        }
        return WGC_OK;
    }
    wgc_error advance(int ssl_error) {
        if (!budget_.remaining()) return WGC_TIMEOUT;
        std::size_t flushed = 0;
        auto error = flush(flushed);
        if (error != WGC_OK) return error;
        if (ssl_error == SSL_ERROR_WANT_WRITE) return flushed ? WGC_OK : WGC_INTERNAL;
        if (ssl_error != SSL_ERROR_WANT_READ) return WGC_RESET;
        std::array<std::uint8_t, 4096> bytes{};
        std::size_t count = 0;
        error = wgc_read(stream_.get(), bytes.data(), chunk_, &count, budget_.remaining());
        if (error != WGC_OK) return error == WGC_CLOSED ? WGC_RESET : error;
        if (!count || count > chunk_) return WGC_INTERNAL;
        ++result_.reads; result_.max_read = std::max(result_.max_read, count);
        if (BIO_write(SSL_get_rbio(ssl_.get()), bytes.data(), static_cast<int>(count)) != static_cast<int>(count)) return WGC_INTERNAL;
        return WGC_OK;
    }
public:
    TLS(Budget& budget, Result& result, std::size_t chunk) : budget_(budget), result_(result), chunk_(chunk) {}
    wgc_error establish(portable_client::Network& network, SSL_CTX* context, const URL& url) {
        result_.stage = "dial";
        auto error = network.connect(url.host, url.family, url.port, budget_.remaining(), stream_);
        if (error != WGC_OK) return error;
        const char* original = nullptr; std::size_t original_size = 0;
        error = wgc_stream_server_name(stream_.get(), &original, &original_size);
        if (error != WGC_OK || !original || std::string_view(original, original_size) != url.host) return WGC_INTERNAL;
        ssl_.reset(SSL_new(context));
        if (!ssl_) return WGC_RESOURCE;
        BIO* input = BIO_new(BIO_s_mem()); BIO* output = BIO_new(BIO_s_mem());
        if (!input || !output) { BIO_free(input); BIO_free(output); return WGC_RESOURCE; }
        BIO_set_mem_eof_return(input, -1);
        SSL_set_bio(ssl_.get(), input, output); // SSL owns both, including failure paths.
        SSL_set_connect_state(ssl_.get());
        const bool numeric = std::all_of(url.host.begin(), url.host.end(), [](unsigned char c) { return (c >= '0' && c <= '9') || c == '.'; });
        if (numeric) {
            if (X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl_.get()), original) != 1) return WGC_INVALID;
        } else {
            if (SSL_set_tlsext_host_name(ssl_.get(), original) != 1 || SSL_set1_host(ssl_.get(), original) != 1) return WGC_INVALID;
            X509_VERIFY_PARAM_set_hostflags(SSL_get0_param(ssl_.get()), X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS);
        }
        result_.stage = "handshake";
        for (;;) {
            ERR_clear_error();
            const int rc = SSL_do_handshake(ssl_.get());
            const int ssl_error = rc == 1 ? SSL_ERROR_NONE : SSL_get_error(ssl_.get(), rc);
            if (rc == 1) break;
            if (SSL_get_verify_result(ssl_.get()) != X509_V_OK) { result_.stage = "verify"; return WGC_DENIED; }
            error = advance(ssl_error);
            if (error != WGC_OK) return error;
        }
        if (SSL_get_verify_result(ssl_.get()) != X509_V_OK || !SSL_get0_peer_certificate(ssl_.get())) { result_.stage = "verify"; return WGC_DENIED; }
        std::size_t flushed = 0;
        error = flush(flushed);
        if (error != WGC_OK) return error;
        ++result_.verified;
        return WGC_OK;
    }
    wgc_error request(const URL& url, std::string& response) {
        result_.stage = "write";
        const auto authority = url.host + (url.port == 443 ? std::string{} : ":" + std::to_string(url.port));
        const auto request = "GET " + url.path + " HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n";
        std::size_t at = 0;
        while (at < request.size()) {
            std::size_t count = 0;
            ERR_clear_error();
            const int rc = SSL_write_ex(ssl_.get(), request.data() + at, request.size() - at, &count);
            const int ssl_error = rc == 1 ? SSL_ERROR_NONE : SSL_get_error(ssl_.get(), rc);
            if (rc == 1) {
                if (!count || count > request.size() - at) return WGC_INTERNAL;
                at += count;
                std::size_t flushed = 0; const auto error = flush(flushed); if (error != WGC_OK) return error;
            } else { const auto error = advance(ssl_error); if (error != WGC_OK) return error; }
        }
        result_.stage = "read";
        for (;;) {
            std::array<char, 1024> bytes{};
            std::size_t count = 0;
            ERR_clear_error();
            const int rc = SSL_read_ex(ssl_.get(), bytes.data(), bytes.size(), &count);
            const int ssl_error = rc == 1 ? SSL_ERROR_NONE : SSL_get_error(ssl_.get(), rc);
            if (rc == 1) {
                if (!count || count > bytes.size() || response.size() + count > 8192) return WGC_TOO_LARGE;
                response.append(bytes.data(), count);
            } else if (ssl_error == SSL_ERROR_ZERO_RETURN) break; // Require authenticated close_notify.
            else { const auto error = advance(ssl_error); if (error != WGC_OK) return error; }
        }
        result_.stage = "shutdown";
        ERR_clear_error();
        if (SSL_shutdown(ssl_.get()) < 0) return WGC_RESET;
        std::size_t flushed = 0;
        return flush(flushed);
    }
};
wgc_error fetch(portable_client::Network& network, SSL_CTX* context, URL url, Budget& budget, Result& result, std::size_t chunk) {
    for (unsigned hop = 0; hop <= 3; ++hop) {
        std::string response;
        { TLS session(budget, result, chunk);
          auto error = session.establish(network, context, url); if (error != WGC_OK) return error;
          error = session.request(url, response); if (error != WGC_OK) return error; }
        result.stage = "http";
        const auto separator = response.find("\r\n\r\n");
        if (separator == std::string::npos || separator > 4096) return WGC_INVALID;
        const auto header = std::string_view(response).substr(0, separator);
        const auto body = std::string_view(response).substr(separator + 4);
        const auto first_line = header.find("\r\n");
        if (first_line == std::string_view::npos) return WGC_INVALID;
        const auto status = header.substr(0, first_line);
        auto fields = header.substr(first_line + 2);
        bool have_length = false, have_location = false;
        std::size_t length = 0;
        std::string_view location;
        while (!fields.empty()) {
            const auto end = fields.find("\r\n");
            const auto line = fields.substr(0, end);
            if (end == std::string_view::npos) fields = {};
            else fields.remove_prefix(end + 2);
            const auto colon = line.find(':');
            if (colon == 0 || colon == std::string_view::npos) return WGC_INVALID;
            std::string name(line.substr(0, colon));
            for (auto& c : name) {
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) return WGC_INVALID;
            }
            auto value = line.substr(colon + 1);
            if (!std::all_of(value.begin(), value.end(), [](unsigned char c) { return c == '\t' || (c >= 32 && c <= 126); })) return WGC_INVALID;
            while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
            while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
            // HTTP field names are case-insensitive. Even identical duplicate
            // framing fields are outside this deliberately narrow client.
            if (name == "transfer-encoding") return WGC_INVALID;
            if (name == "content-length") {
                if (have_length || value.empty()) return WGC_INVALID;
                have_length = true;
                const auto parsed = std::from_chars(value.data(), value.data() + value.size(), length);
                if (parsed.ec != std::errc{} || parsed.ptr != value.data() + value.size() || length > 4096) return WGC_INVALID;
            } else if (name == "location") {
                if (have_location || value.empty()) return WGC_INVALID;
                have_location = true; location = value;
            }
        }
        if (!have_length || length != body.size()) return WGC_INVALID;
        if (status == "HTTP/1.1 200 OK") {
            if (body != "verified\n") return WGC_INVALID;
            result.body = body.size(); result.stage = "complete"; return WGC_OK;
        }
        if (status != "HTTP/1.1 302 Found" || !body.empty() || !have_location) return WGC_INVALID;
        if (!redirect_url(location, url)) return WGC_DENIED;
        ++result.redirects; // A fresh named dial and TLS identity check on every hop.
    }
    return WGC_TOO_LARGE;
}
int run(int argc, char** argv, Result& result) {
    URL url; const char* trust = nullptr; std::uint32_t chunk = 4096, timeout = 10000, port = 7009;
    for (int i = 1; i < argc; ++i) {
        if (i + 1 == argc) return WGC_INVALID;
        const std::string_view option(argv[i]), value(argv[++i]);
        if (option == "--trust" && !trust && !value.empty()) trust = argv[i];
        else if (option == "--host") url.host = value;
        else if (option == "--path") url.path = value;
        else if (option == "--family") {
            if (value != "4" && value != "6") return WGC_INVALID;
            url.family = value == "6" ? WGC_IPV6 : WGC_IPV4;
        }
        else if (option == "--port") { if (!number(value, 65535, port)) return WGC_INVALID; }
        else if (option == "--io-chunk") { if (!number(value, 4096, chunk)) return WGC_INVALID; }
        else if (option == "--timeout-ms") { if (!number(value, 30000, timeout)) return WGC_INVALID; }
        else return WGC_INVALID;
    }
    if (!trust || !host_valid(url.host) || !path_valid(url.path)) return WGC_INVALID;
    url.port = static_cast<std::uint16_t>(port);
    // Explicit local trust only. Environment/config files cannot select a
    // proxy, certificate fetcher, provider configuration or system trust store.
    if (OPENSSL_init_ssl(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr) != 1) return WGC_INTERNAL;
    Context context(SSL_CTX_new(TLS_client_method()));
    if (!context) return WGC_RESOURCE;
    result.stage = "trust";
    if (SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION) != 1 || SSL_CTX_load_verify_locations(context.get(), trust, nullptr) != 1) return WGC_INVALID;
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_options(context.get(), SSL_OP_NO_COMPRESSION | SSL_OP_NO_RENEGOTIATION);
    SSL_CTX_set_session_cache_mode(context.get(), SSL_SESS_CACHE_OFF);
    SSL_CTX_set_max_cert_list(context.get(), 32768);
    SSL_CTX_set_mode(context.get(), SSL_MODE_ENABLE_PARTIAL_WRITE);
    example_profile profile{};
    if (!example_load(&profile, 1)) { example_wipe(&profile, sizeof(profile)); result.stage = "input"; return WGC_INVALID; }
    example_select_family(&profile, url.family);
    portable_client::Network network;
    result.stage = "open";
    auto error = network.start(profile.config);
    example_wipe(profile.private_key, sizeof(profile.private_key)); example_wipe(profile.peer_key, sizeof(profile.peer_key));
    if (error != WGC_OK) return error;
    Budget budget(timeout);
    error = fetch(network, context.get(), url, budget, result, chunk);
    const auto closed = network.stop();
    return error == WGC_OK ? closed : error;
}
}
int main(int argc, char** argv) {
    Result result; wgc_error error = WGC_INTERNAL;
    try { error = run(argc, argv, result); } catch (...) { result.stage = "internal"; }
    std::printf("{\"result\":%d,\"stage\":\"%s\",\"verified\":%u,\"redirects\":%u,\"body\":%zu,\"reads\":%zu,\"writes\":%zu,\"max_read\":%zu,\"max_write\":%zu}\n",
                error, result.stage, result.verified, result.redirects, result.body, result.reads, result.writes, result.max_read, result.max_write);
    return error == WGC_OK ? 0 : 1;
}
