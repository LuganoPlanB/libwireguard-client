// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WIREGUARD_CLIENT_H
#define WIREGUARD_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define WGC_ABI_VERSION UINT32_C(1)

/* Fixed library values, never errno or a vendor enumeration. */
typedef int32_t wgc_error;
#define WGC_OK          INT32_C(0)
#define WGC_INVALID     INT32_C(1)
#define WGC_BUSY        INT32_C(2)
#define WGC_DENIED      INT32_C(3)
#define WGC_UNSUPPORTED INT32_C(4)
#define WGC_TIMEOUT     INT32_C(5)
#define WGC_CANCELED    INT32_C(6)
#define WGC_CLOSED      INT32_C(7)
#define WGC_RESET       INT32_C(8)
#define WGC_DNS         INT32_C(9)
#define WGC_TOO_LARGE   INT32_C(10)
#define WGC_RESOURCE    INT32_C(11)
#define WGC_INTERNAL    INT32_C(12)

typedef struct wgc_tunnel wgc_tunnel;
typedef struct wgc_stream wgc_stream;
typedef struct wgc_datagram wgc_datagram;

#define WGC_IPV4 UINT32_C(4)
#define WGC_IPV6 UINT32_C(6)
/* Network-order address octets. IPv4 uses the first four, then twelve zeros.
 * No native family, scope ID, hostname, mapped IPv6 or implicit family. */
typedef struct wgc_address {
    uint32_t family;
    uint8_t octets[16];
} wgc_address;

typedef struct wgc_endpoint {
    wgc_address address;
    uint16_t port; /* Host order, nonzero. */
    uint16_t reserved; /* Must be zero. */
} wgc_endpoint;

typedef struct wgc_prefix {
    wgc_address address;
    uint32_t length;
} wgc_prefix;

/* Input storage is borrowed only during open; the validated copy is owned by
 * the library. Sizes/counts describe elements, key lengths describe bytes. */
typedef struct wgc_config {
    uint32_t size;
    uint32_t version;
    const uint8_t *private_key;
    uint32_t private_key_size;
    const uint8_t *peer_key;
    uint32_t peer_key_size;
    const uint8_t *preshared_key;
    uint32_t preshared_key_size;
    const wgc_address *local_addresses;
    uint32_t local_address_count;
    const wgc_prefix *allowed_prefixes;
    uint32_t allowed_prefix_count;
    wgc_endpoint peer;
    const wgc_endpoint *resolver; /* NULL disables DNS. Inner numeric address. */
    uint32_t mtu; /* Inner IP bytes: 576..1420, at least 1280 with IPv6.
                   * Provision for outer headers/padding; no automatic path sizing. */
    uint32_t keepalive_seconds;
} wgc_config;

#define WGC_STATE_OPEN UINT32_C(1)
#define WGC_STATE_CLOSING UINT32_C(2)
#define WGC_STATE_CLOSED UINT32_C(3)
typedef struct wgc_tunnel_status {
    uint32_t size;
    uint32_t version;
    uint32_t state;
    wgc_error terminal_error;
    uint64_t transmitted_bytes;
    uint64_t received_bytes;
    /* A successful handshake observed in this generation; not peer liveness. */
    uint32_t authenticated;
    uint32_t reserved;
} wgc_tunnel_status;

/* Implemented now: returns a static ASCII name borrowed for process lifetime.
 * Clears *name before validation. Unknown code or NULL output is INVALID.
 * Never allocates, performs I/O, or throws. Transport operations are specified
 * in docs/api.md and enter this header only with their implementations. */
wgc_error wgc_error_name(wgc_error code, const char **name);

/* Pure bounded validation; never opens a tunnel, starts workers, initializes
 * crypto/entropy, performs networking, or retains caller storage. Own temporary
 * key copies are securely wiped before return. No transport readiness claim. */
wgc_error wgc_config_validate(const wgc_config *config);

/* Open publishes only after local startup. A silent peer may still be OPEN.
 * Close is idempotent while the reference lives. Cancel is sticky; explicit
 * close completes cleanup. Release never races another use; NULL is harmless.
 * Status requires this exact size/version and preserves unknown layouts. */
wgc_error wgc_open(const wgc_config *config, wgc_tunnel **out);
wgc_error wgc_close(wgc_tunnel *tunnel);
void wgc_release(wgc_tunnel *tunnel);
wgc_error wgc_cancel(wgc_tunnel *tunnel);
wgc_error wgc_status(wgc_tunnel *tunnel, wgc_tunnel_status *out);

/* Numeric IPv4/IPv6 TCP through the tunnel only. One read and one write may
 * overlap. Positive partial counts transfer ownership of exactly that prefix.
 * Timeouts are relative monotonic nanoseconds; zero never waits. Cancel is
 * sticky. Release requires quiescent callers and aborts the connection. */
wgc_error wgc_dial(wgc_tunnel *, const wgc_endpoint *, uint64_t timeout_ns, wgc_stream **out);
wgc_error wgc_read(wgc_stream *, void *, size_t capacity, size_t *count, uint64_t timeout_ns);
wgc_error wgc_write(wgc_stream *, const void *, size_t size, size_t *count, uint64_t timeout_ns);
/* Admitted half-close is irreversible even on timeout; success queues FIN
 * behind accepted bytes. Shares writer admission; reads remain available. */
wgc_error wgc_shutdown_write(wgc_stream *, uint64_t timeout_ns);
wgc_error wgc_stream_cancel(wgc_stream *);
void wgc_stream_release(wgc_stream *);

/* Connected IPv4/IPv6 UDP inside the tunnel. Atomic sends copy one whole message,
 * including size zero. Receives consume one message; TOO_LARGE drops it and
 * reports its required size with a cleared source and untouched buffer.
 * NULL buffer with zero size/capacity is valid. Cancellation is sticky.
 * A zero-time send reports RESOURCE on queue pressure; timed waits can TIMEOUT. */
wgc_error wgc_udp_open(wgc_tunnel *, const wgc_endpoint *, wgc_datagram **out);
wgc_error wgc_udp_send(wgc_datagram *, const void *, size_t size, uint64_t timeout_ns);
wgc_error wgc_udp_recv(wgc_datagram *, void *, size_t capacity, size_t *count,
                       wgc_endpoint *source, uint64_t timeout_ns);
wgc_error wgc_udp_cancel(wgc_datagram *);
void wgc_udp_release(wgc_datagram *);

/* Bounded ASCII DNS A/AAAA lookup through the explicitly configured inner
 * resolver only. Numeric literals issue no query. IDNA belongs to the caller.
 * No search domains, host lookup, mDNS, cache or fallback transport. DNS TC or
 * an oversized reply/answer set returns TOO_LARGE; no TCP retry is implemented.
 * Failure leaves answers unchanged and clears count. Capacity must be positive. */
wgc_error wgc_resolve(wgc_tunnel *, const char *name, size_t name_size,
                      uint32_t family, wgc_address *answers, size_t capacity,
                      size_t *count, uint64_t timeout_ns);

/* Resolve and dial one explicit family, retrying permitted candidates only
 * after definitive reset/refusal, with one original deadline. No family,
 * resolver or host fallback. Failure publishes NULL. The input name is copied. */
wgc_error wgc_dial_hostname(wgc_tunnel *, const char *name, size_t name_size,
                            uint32_t family, uint16_t port, uint64_t timeout_ns,
                            wgc_stream **out);
/* Borrowed immutable exact input for caller TLS verification/SNI, NUL-terminated
 * in addition to the counted length. Valid until stream release, even after
 * close. Numeric wgc_dial has no name: success returns NULL/zero. No TLS is
 * performed by this library; an address result never substitutes for identity. */
wgc_error wgc_stream_server_name(const wgc_stream *, const char **name, size_t *name_size);

#ifdef __cplusplus
}
#endif
#endif
