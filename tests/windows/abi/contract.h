// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_WINDOWS_ABI_CONTRACT_H
#define WGC_WINDOWS_ABI_CONTRACT_H

#include "wireguard_client.h"
#include "wireguard_client.h"
#include <limits.h>

#if !defined(_MSC_VER) || !defined(_WIN64) || !defined(_M_X64) || defined(_M_ARM64EC)
#error WGC_ABI_TARGET: native MSVC x64 required
#endif
#if !defined(_MT) || defined(_DLL)
#error WGC_ABI_CRT: static multithreaded CRT required
#endif
#ifndef WGC_ABI_DEBUG
#error WGC_ABI_CRT: configuration must be explicit
#endif
#if (WGC_ABI_DEBUG && !defined(_DEBUG)) || (!WGC_ABI_DEBUG && defined(_DEBUG))
#error WGC_ABI_CRT: wrong Debug or Release runtime
#endif

#ifdef __cplusplus
#include <bit>
#include <type_traits>
#if __cplusplus != 202002L
#error WGC_ABI_LANGUAGE: exact C++20 required
#endif
#define WGC_ASSERT(condition) static_assert(condition, "WGC_ABI_LAYOUT: " #condition)
#define WGC_ALIGN(type) alignof(type)
#define WGC_SIGNATURE(name, ...) static_assert(std::is_same_v<decltype(&name), __VA_ARGS__>, "WGC_ABI_CALL: " #name)
WGC_ASSERT(std::endian::native == std::endian::little);
WGC_ASSERT(std::is_standard_layout_v<wgc_config>);
WGC_ASSERT(std::is_trivially_copyable_v<wgc_tunnel_status>);
#else
#if !defined(__STDC_VERSION__) || __STDC_VERSION__ != 201710L
#error WGC_ABI_LANGUAGE: exact C17 required
#endif
#define WGC_ASSERT(condition) _Static_assert(condition, "WGC_ABI_LAYOUT: " #condition)
#define WGC_ALIGN(type) _Alignof(type)
#define WGC_SIGNATURE(name, ...) _Static_assert(_Generic(&name, __VA_ARGS__: 1, default: 0), "WGC_ABI_CALL: " #name)
#endif

WGC_ASSERT(CHAR_BIT == 8 && sizeof(void *) == 8 && sizeof(size_t) == 8 && sizeof(long) == 4);
WGC_ASSERT(sizeof(uint16_t) == 2 && sizeof(uint32_t) == 4 && sizeof(uint64_t) == 8);
WGC_ASSERT(sizeof(wgc_error) == 4 && ((wgc_error)-1) < 0);
WGC_ASSERT(WGC_ABI_VERSION == 1 && WGC_IPV4 == 4 && WGC_IPV6 == 6);
WGC_ASSERT(WGC_OK == 0 && WGC_INVALID == 1 && WGC_BUSY == 2 && WGC_DENIED == 3);
WGC_ASSERT(WGC_UNSUPPORTED == 4 && WGC_TIMEOUT == 5 && WGC_CANCELED == 6 && WGC_CLOSED == 7);
WGC_ASSERT(WGC_RESET == 8 && WGC_DNS == 9 && WGC_TOO_LARGE == 10 && WGC_RESOURCE == 11 && WGC_INTERNAL == 12);
WGC_ASSERT(WGC_STATE_OPEN == 1 && WGC_STATE_CLOSING == 2 && WGC_STATE_CLOSED == 3);
WGC_ASSERT(sizeof(wgc_address) == 20 && WGC_ALIGN(wgc_address) == 4);
WGC_ASSERT(sizeof(wgc_endpoint) == 24 && WGC_ALIGN(wgc_endpoint) == 4);
WGC_ASSERT(sizeof(wgc_prefix) == 24 && WGC_ALIGN(wgc_prefix) == 4);
WGC_ASSERT(sizeof(wgc_config) == 128 && WGC_ALIGN(wgc_config) == 8);
WGC_ASSERT(sizeof(wgc_tunnel_status) == 40 && WGC_ALIGN(wgc_tunnel_status) == 8);
#define WGC_OFFSET(type, member, offset) WGC_ASSERT(offsetof(type, member) == offset)
WGC_OFFSET(wgc_address, family, 0); WGC_OFFSET(wgc_address, octets, 4);
WGC_OFFSET(wgc_endpoint, address, 0); WGC_OFFSET(wgc_endpoint, port, 20); WGC_OFFSET(wgc_endpoint, reserved, 22);
WGC_OFFSET(wgc_prefix, address, 0); WGC_OFFSET(wgc_prefix, length, 20);
WGC_OFFSET(wgc_config, size, 0); WGC_OFFSET(wgc_config, version, 4);
WGC_OFFSET(wgc_config, private_key, 8); WGC_OFFSET(wgc_config, private_key_size, 16);
WGC_OFFSET(wgc_config, peer_key, 24); WGC_OFFSET(wgc_config, peer_key_size, 32);
WGC_OFFSET(wgc_config, preshared_key, 40); WGC_OFFSET(wgc_config, preshared_key_size, 48);
WGC_OFFSET(wgc_config, local_addresses, 56); WGC_OFFSET(wgc_config, local_address_count, 64);
WGC_OFFSET(wgc_config, allowed_prefixes, 72); WGC_OFFSET(wgc_config, allowed_prefix_count, 80);
WGC_OFFSET(wgc_config, peer, 84); WGC_OFFSET(wgc_config, resolver, 112);
WGC_OFFSET(wgc_config, mtu, 120); WGC_OFFSET(wgc_config, keepalive_seconds, 124);
WGC_OFFSET(wgc_tunnel_status, size, 0); WGC_OFFSET(wgc_tunnel_status, version, 4);
WGC_OFFSET(wgc_tunnel_status, state, 8); WGC_OFFSET(wgc_tunnel_status, terminal_error, 12);
WGC_OFFSET(wgc_tunnel_status, transmitted_bytes, 16); WGC_OFFSET(wgc_tunnel_status, received_bytes, 24);
WGC_OFFSET(wgc_tunnel_status, authenticated, 32); WGC_OFFSET(wgc_tunnel_status, reserved, 36);

// Type checks are unevaluated: they reference no production implementation.
WGC_SIGNATURE(wgc_error_name, wgc_error (__cdecl *)(wgc_error, const char **));
WGC_SIGNATURE(wgc_config_validate, wgc_error (__cdecl *)(const wgc_config *));
WGC_SIGNATURE(wgc_open, wgc_error (__cdecl *)(const wgc_config *, wgc_tunnel **));
WGC_SIGNATURE(wgc_close, wgc_error (__cdecl *)(wgc_tunnel *));
WGC_SIGNATURE(wgc_cancel, wgc_error (__cdecl *)(wgc_tunnel *));
WGC_SIGNATURE(wgc_release, void (__cdecl *)(wgc_tunnel *));
WGC_SIGNATURE(wgc_status, wgc_error (__cdecl *)(wgc_tunnel *, wgc_tunnel_status *));
WGC_SIGNATURE(wgc_dial, wgc_error (__cdecl *)(wgc_tunnel *, const wgc_endpoint *, uint64_t, wgc_stream **));
WGC_SIGNATURE(wgc_read, wgc_error (__cdecl *)(wgc_stream *, void *, size_t, size_t *, uint64_t));
WGC_SIGNATURE(wgc_write, wgc_error (__cdecl *)(wgc_stream *, const void *, size_t, size_t *, uint64_t));
WGC_SIGNATURE(wgc_shutdown_write, wgc_error (__cdecl *)(wgc_stream *, uint64_t));
WGC_SIGNATURE(wgc_stream_cancel, wgc_error (__cdecl *)(wgc_stream *));
WGC_SIGNATURE(wgc_stream_release, void (__cdecl *)(wgc_stream *));
WGC_SIGNATURE(wgc_udp_open, wgc_error (__cdecl *)(wgc_tunnel *, const wgc_endpoint *, wgc_datagram **));
WGC_SIGNATURE(wgc_udp_send, wgc_error (__cdecl *)(wgc_datagram *, const void *, size_t, uint64_t));
WGC_SIGNATURE(wgc_udp_recv, wgc_error (__cdecl *)(wgc_datagram *, void *, size_t, size_t *, wgc_endpoint *, uint64_t));
WGC_SIGNATURE(wgc_udp_cancel, wgc_error (__cdecl *)(wgc_datagram *));
WGC_SIGNATURE(wgc_udp_release, void (__cdecl *)(wgc_datagram *));
WGC_SIGNATURE(wgc_resolve, wgc_error (__cdecl *)(wgc_tunnel *, const char *, size_t, uint32_t, wgc_address *, size_t, size_t *, uint64_t));
WGC_SIGNATURE(wgc_dial_hostname, wgc_error (__cdecl *)(wgc_tunnel *, const char *, size_t, uint32_t, uint16_t, uint64_t, wgc_stream **));
WGC_SIGNATURE(wgc_stream_server_name, wgc_error (__cdecl *)(const wgc_stream *, const char **, size_t *));

#ifdef __cplusplus
extern "C" {
#endif
// Only this test-only symbol is implemented by the standalone library.
wgc_error __cdecl wgc_abi_exchange(const wgc_config *, wgc_tunnel_status *);
#ifdef __cplusplus
}
#endif
#endif
