// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include <string.h>

/* A provisioned peer must forward or serve 10.77.0.1:8079. Config/key storage
 * comes from the embedding application, offline. No bootstrap DNS is used. */
wgc_error wgc_numeric_echo(const wgc_config *config) {
    wgc_tunnel *tunnel = NULL; wgc_stream *stream = NULL;
    uint8_t sent[4096], received[4096]; size_t written = 0, read = 0;
    for (size_t i = 0; i < sizeof(sent); ++i) sent[i] = (uint8_t)(i * 73 + i / 17);
    wgc_endpoint remote = {{WGC_IPV4, {10,77,0,1}}, 8079, 0};
    wgc_error result = wgc_open(config, &tunnel);
    if (result != WGC_OK) return result;
    result = wgc_dial(tunnel, &remote, UINT64_C(6000000000), &stream);
    wgc_tunnel_status before = {0}; before.size = sizeof(before); before.version = WGC_ABI_VERSION;
    if (result == WGC_OK) result = wgc_status(tunnel, &before);
    while (result == WGC_OK && written < sizeof(sent)) {
        size_t count = 0;
        result = wgc_write(stream, sent + written, sizeof(sent) - written, &count, UINT64_C(3000000000));
        written += count;
    }
    while (result == WGC_OK && read < sizeof(received)) {
        size_t count = 0;
        /* Permit the peer's initial three-second TCP retransmission interval
         * when the functional test deliberately delivers segments out of order. */
        result = wgc_read(stream, received + read, sizeof(received) - read, &count, UINT64_C(6000000000));
        read += count;
    }
    if (result == WGC_OK && memcmp(sent, received, sizeof(sent))) result = WGC_INTERNAL;
    if (result == WGC_OK) {
        wgc_tunnel_status status = {0}; status.size = sizeof(status); status.version = WGC_ABI_VERSION;
        result = wgc_status(tunnel, &status);
        if (result == WGC_OK && (!status.authenticated || status.transmitted_bytes <= before.transmitted_bytes ||
                                 status.received_bytes <= before.received_bytes)) result = WGC_INTERNAL;
    }
    wgc_stream_release(stream);
    { wgc_error closed = wgc_close(tunnel); if (result == WGC_OK) result = closed; }
    wgc_release(tunnel); return result;
}
