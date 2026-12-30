// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WIREGUARD_CLIENT_H
#define WIREGUARD_CLIENT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * @file wireguard_client.h
 * @brief Tunnel TCP, UDP and DNS traffic through a single WireGuard peer.
 *
 * Include this header from C17 or C++20. Use live, nonoverlapping buffers.
 * Timeouts are relative to call entry on a monotonic clock. Zero never waits.
 * One reader and one writer may share a flow. A second reader or writer gets
 * WGC_BUSY. Cancel before joining tasks and release each owned handle once.
 * Never race release with any other call. Releasing NULL is harmless.
 */

#define WGC_ABI_VERSION UINT32_C(1)  /**< Set the version field of configuration and status to this value. */

/** Stable library result code, independent of errno. */
typedef int32_t wgc_error;
#define WGC_OK          INT32_C(0)  /**< Success. */
#define WGC_INVALID     INT32_C(1)  /**< Invalid argument or malformed input. */
#define WGC_BUSY        INT32_C(2)  /**< Tunnel slot or flow direction in use. */
#define WGC_DENIED      INT32_C(3)  /**< Destination or family denied by policy. */
#define WGC_UNSUPPORTED INT32_C(4)  /**< Unsupported layout or operation. */
#define WGC_TIMEOUT     INT32_C(5)  /**< Wait budget expired. */
#define WGC_CANCELED    INT32_C(6)  /**< Operation canceled. */
#define WGC_CLOSED      INT32_C(7)  /**< Handle closed or TCP end of stream. */
#define WGC_RESET       INT32_C(8)  /**< Connection reset or refused. */
#define WGC_DNS         INT32_C(9)  /**< Missing resolver or DNS failure. */
#define WGC_TOO_LARGE   INT32_C(10)  /**< Message or answer set too large. */
#define WGC_RESOURCE    INT32_C(11)  /**< Resource limit reached. */
#define WGC_INTERNAL    INT32_C(12)  /**< Internal failure. */

/** Tunnel handle owned by the caller of wgc_open(). */
typedef struct wgc_tunnel wgc_tunnel;
/** TCP connection. Release with wgc_stream_release(). */
typedef struct wgc_stream wgc_stream;
/** Connected UDP flow. Release with wgc_udp_release(). */
typedef struct wgc_datagram wgc_datagram;

#define WGC_IPV4 UINT32_C(4)  /**< IPv4 address. */
#define WGC_IPV6 UINT32_C(6)  /**< IPv6 address. */

/** Numeric IP address without a scope ID or IPv4-mapped IPv6 encoding. */
typedef struct wgc_address {
    uint32_t family; /**< WGC_IPV4 or WGC_IPV6. */
    uint8_t octets[16]; /**< Network order. Zero the last 12 bytes for IPv4. */
} wgc_address;

/** IP address and port. */
typedef struct wgc_endpoint {
    wgc_address address; /**< Numeric address. */
    uint16_t port; /**< Nonzero port in host order. */
    uint16_t reserved; /**< Set to zero. */
} wgc_endpoint;

/** Allowed destination network. */
typedef struct wgc_prefix {
    wgc_address address; /**< Network address. The library clears host bits. */
    uint32_t length; /**< Prefix length in bits, 0–32 for IPv4 or 0–128 for IPv6. */
} wgc_prefix;

/** Tunnel settings. Zero-initialize before filling the fields. The library copies inputs during wgc_open(). */
typedef struct wgc_config {
    uint32_t size; /**< sizeof(wgc_config). */
    uint32_t version; /**< WGC_ABI_VERSION. */
    const uint8_t *private_key; /**< Local private key, 32 raw bytes. */
    uint32_t private_key_size; /**< Must be 32. */
    const uint8_t *peer_key; /**< Peer public key, 32 raw bytes. */
    uint32_t peer_key_size; /**< Must be 32. */
    const uint8_t *preshared_key; /**< Optional 32-byte shared secret or NULL. */
    uint32_t preshared_key_size; /**< 32 if present, otherwise zero. */
    const wgc_address *local_addresses; /**< Inner source addresses, at most one per family. */
    uint32_t local_address_count; /**< One or two entries. */
    const wgc_prefix *allowed_prefixes; /**< Permitted inner routes. Each family needs a local address. */
    uint32_t allowed_prefix_count; /**< 1 to 256 entries. */
    wgc_endpoint peer; /**< Outer UDP destination. */
    const wgc_endpoint *resolver; /**< Permitted inner DNS endpoint or NULL to disable DNS. */
    uint32_t mtu; /**< Inner IP limit in bytes, 576–1420. IPv6 requires at least 1280. */
    uint32_t keepalive_seconds; /**< 0 disables keepalive. Maximum 65535 seconds. */
} wgc_config;

#define WGC_STATE_OPEN UINT32_C(1)  /**< Local startup complete. */
#define WGC_STATE_CLOSING UINT32_C(2)  /**< Shutdown in progress. */
#define WGC_STATE_CLOSED UINT32_C(3)  /**< Tunnel closed. */
/** Tunnel snapshot. Set size and version before calling wgc_status(). */
typedef struct wgc_tunnel_status {
    uint32_t size; /**< sizeof(wgc_tunnel_status). */
    uint32_t version; /**< WGC_ABI_VERSION. */
    uint32_t state; /**< WGC_STATE_OPEN, WGC_STATE_CLOSING or WGC_STATE_CLOSED. */
    wgc_error terminal_error; /**< First terminal failure, WGC_CANCELED after cancellation, or WGC_OK. */
    uint64_t transmitted_bytes; /**< Bytes sent, including protocol overhead. */
    uint64_t received_bytes; /**< Bytes received, including protocol overhead. */

    uint32_t authenticated; /**< One after a successful handshake, even if connectivity later fails. */
    uint32_t reserved; /**< Always zero on success. */
} wgc_tunnel_status;

/** @name Configuration and tunnel lifetime
 * @{ */
/**
 * @brief Look up a result without allocating or doing I/O.
 * @param[in] code Library result.
 * @param[out] name Static ASCII string valid for process lifetime, or NULL on failure.
 * @return WGC_OK or WGC_INVALID for an unknown code or missing output.
 */
wgc_error wgc_error_name(wgc_error code, const char **name);

/**
 * @brief Check settings offline without starting workers or retaining inputs.
 * Temporary key copies are wiped before return.
 * @param[in] config Provisioned settings with size and version initialized.
 * @return WGC_OK for valid settings. This does not test connectivity.
 */
wgc_error wgc_config_validate(const wgc_config *config);

/**
 * @brief Copy the settings and start the only tunnel in this process.
 * A silent peer can still pass local startup.
 * @param[in] config Provisioned settings with size and version initialized.
 * @param[out] out Owned tunnel or NULL on failure. Close and release it when done.
 * @return WGC_OK on local startup or an error such as WGC_BUSY if already open.
 */
wgc_error wgc_open(const wgc_config *config, wgc_tunnel **out);

/**
 * @brief Stop workers, wipe keys and free the process slot.
 * Repeated calls are safe while you own the handle.
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @return WGC_OK or the first terminal failure.
 */
wgc_error wgc_close(wgc_tunnel *tunnel);

/**
 * @brief Close if needed and drop the tunnel reference. Call wgc_close() first to check errors.
 * @param[in] tunnel Owned tunnel or NULL. Join all callers before release.
 */
void wgc_release(wgc_tunnel *tunnel);

/**
 * @brief Wake pending calls and reject new work permanently. Finish with wgc_close().
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @return WGC_OK on success or a tunnel error.
 */
wgc_error wgc_cancel(wgc_tunnel *tunnel);

/**
 * @brief Read a snapshot, even after close. Check terminal_error for transport failure.
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @param[in,out] out Set size and version before calling. Receives the snapshot.
 * @return WGC_OK or an error. WGC_UNSUPPORTED leaves an unknown layout untouched.
 */
wgc_error wgc_status(wgc_tunnel *tunnel, wgc_tunnel_status *out);

/** @} */

/** @name TCP streams
 * @{ */
/**
 * @brief Connect to an allowed numeric destination through the tunnel.
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @param[in] destination Numeric inner address and port.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @param[out] out Owned stream or NULL on failure. Release with wgc_stream_release().
 * @return WGC_OK on connection or an error such as WGC_DENIED or WGC_TIMEOUT.
 */
wgc_error wgc_dial(wgc_tunnel *tunnel, const wgc_endpoint *destination,
                   uint64_t timeout_ns, wgc_stream **out);

/**
 * @brief Read available bytes. A successful read can be shorter than requested.
 * @param[in] stream Connected TCP stream.
 * @param[out] buffer Destination for the bytes read.
 * @param[in] capacity Available bytes, greater than zero.
 * @param[out] count Bytes read, zero on error.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @return WGC_OK for data or WGC_CLOSED at EOF after buffered data drains.
 */
wgc_error wgc_read(wgc_stream *stream, void *buffer, size_t capacity, size_t *count,
                   uint64_t timeout_ns);

/**
 * @brief Queue bytes for transmission. Retry only the unwritten suffix.
 * @param[in] stream Connected TCP stream.
 * @param[in] buffer Bytes to send.
 * @param[in] size Input length in bytes, greater than zero.
 * @param[out] count Accepted prefix length, zero on error.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @return WGC_OK when bytes enter the queue. Delivery requires application confirmation.
 */
wgc_error wgc_write(wgc_stream *stream, const void *buffer, size_t size, size_t *count,
                    uint64_t timeout_ns);

/**
 * @brief Queue FIN after accepted bytes and keep reading.
 * Once admitted, even a timeout ends further writes. Repeat to check completion.
 * @param[in] stream Connected TCP stream.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @return WGC_OK when FIN is queued, WGC_BUSY for writer contention or another error.
 */
wgc_error wgc_shutdown_write(wgc_stream *stream, uint64_t timeout_ns);

/**
 * @brief Abort both directions permanently and wake pending calls.
 * @param[in] stream Connected TCP stream.
 * @return WGC_OK on success or a stream error.
 */
wgc_error wgc_stream_cancel(wgc_stream *stream);

/**
 * @brief Drop the stream and abort any remaining connection.
 * @param[in] stream Owned stream or NULL. Join all callers before release.
 */
void wgc_stream_release(wgc_stream *stream);

/** @} */

/** @name Connected UDP
 * @{ */
/**
 * @brief Bind a flow to one allowed destination without sending a packet.
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @param[in] destination Numeric inner address and port.
 * @param[out] out Owned flow or NULL on failure. Release with wgc_udp_release().
 * @return WGC_OK on local setup or an error such as WGC_DENIED.
 */
wgc_error wgc_udp_open(wgc_tunnel *tunnel, const wgc_endpoint *destination,
                       wgc_datagram **out);

/**
 * @brief Copy one whole message. The payload limit is MTU minus 28 bytes for IPv4 or 48 for IPv6.
 * @param[in] flow Connected UDP flow.
 * @param[in] buffer Payload or NULL for an empty message.
 * @param[in] size Payload length in bytes, possibly zero.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @return WGC_OK if queued. Queue pressure can cause WGC_RESOURCE on a poll or WGC_TIMEOUT when waiting.
 */
wgc_error wgc_udp_send(wgc_datagram *flow, const void *buffer, size_t size,
                       uint64_t timeout_ns);

/**
 * @brief Consume one reply. A short buffer drops the message and leaves the buffer intact.
 * @param[in] flow Connected UDP flow.
 * @param[out] buffer Payload destination or NULL for zero capacity.
 * @param[in] capacity Buffer size in bytes.
 * @param[out] count Message size on success or WGC_TOO_LARGE, otherwise zero.
 * @param[out] source Sender on success, cleared on failure.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @return WGC_OK for a complete message or WGC_TOO_LARGE for a short buffer.
 */
wgc_error wgc_udp_recv(wgc_datagram *flow, void *buffer, size_t capacity, size_t *count,
                       wgc_endpoint *source, uint64_t timeout_ns);

/**
 * @brief Permanently stop sends and receives and wake pending calls.
 * @param[in] flow Connected UDP flow.
 * @return WGC_OK on success or a flow error.
 */
wgc_error wgc_udp_cancel(wgc_datagram *flow);

/**
 * @brief Drop the flow and discard queued replies.
 * @param[in] flow Owned flow or NULL. Join all callers before release.
 */
void wgc_udp_release(wgc_datagram *flow);

/** @} */

/** @name DNS and server identity
 * @{ */
/**
 * @brief Look up A or AAAA records through the configured inner resolver only.
 * Numeric literals skip DNS. No host lookup, search domains, cache or TCP fallback.
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @param[in] name ASCII hostname or numeric literal. Convert IDNs to ASCII first.
 * @param[in] name_size Byte length excluding the terminating NUL.
 * @param[in] family WGC_IPV4 or WGC_IPV6.
 * @param[out] answers Permitted addresses. Unchanged on failure.
 * @param[in] capacity Positive number of address slots.
 * @param[out] count Addresses written, zero on failure.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @return WGC_OK on success, WGC_TOO_LARGE for truncation or excess answers, or another error.
 */
wgc_error wgc_resolve(wgc_tunnel *tunnel, const char *name, size_t name_size,
                      uint32_t family, wgc_address *answers, size_t capacity,
                      size_t *count, uint64_t timeout_ns);

/**
 * @brief Resolve and connect within one deadline.
 * Only a refusal or reset advances to the next permitted address in this family.
 * @param[in] tunnel Tunnel returned by wgc_open().
 * @param[in] name ASCII hostname or numeric literal. Convert IDNs to ASCII first.
 * @param[in] name_size Byte length excluding the terminating NUL.
 * @param[in] family WGC_IPV4 or WGC_IPV6.
 * @param[in] port Nonzero destination port in host order.
 * @param[in] timeout_ns Wait budget in nanoseconds. Zero polls once.
 * @param[out] out Owned stream or NULL on failure. Release with wgc_stream_release().
 * @return WGC_OK on connection or a lookup or connection error.
 */
wgc_error wgc_dial_hostname(wgc_tunnel *tunnel, const char *name, size_t name_size,
                            uint32_t family, uint16_t port, uint64_t timeout_ns, wgc_stream **out);

/**
 * @brief Get the original input to wgc_dial_hostname() for application TLS checks.
 * The library does not perform TLS. A numeric wgc_dial() has no name.
 * @param[in] stream Connected TCP stream.
 * @param[out] name Borrowed NUL-terminated string valid until stream release, or NULL.
 * @param[out] name_size Length excluding NUL, zero if absent.
 * @return WGC_OK even when no name is available, or WGC_INVALID for invalid arguments.
 */
wgc_error wgc_stream_server_name(const wgc_stream *stream, const char **name,
                                 size_t *name_size);

/** @} */

#ifdef __cplusplus
}
#endif
#endif
