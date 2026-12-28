// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "engine_bridge.h"
#include "vendor_prefix.h"
#include "wireguard.h"
#include "device/wg_device.h"
#include "peer/wg_peer.h"
#include <sodium.h>
#include <stdlib.h>
#include <string.h>

struct wgc_engine_device { wg_device_t *device; wg_peer_t *peer; };
static int result(wg_error_t value) {
    return value == WG_OK ? 0 : value == WG_ERR_NO_MEMORY ? 1 :
        value == WG_ERR_INVALID_ARGUMENT ? 2 : 3;
}
int wgc_engine_create(struct wgc_engine_device **out, const void *tun, const void *bind) {
    if (!out || !tun || !bind) return 2;
    *out = NULL;
    int status = result(wg_init());
    if (status) return status;
    struct wgc_engine_device *value = calloc(1, sizeof(*value));
    if (!value) return 1;
    /* NULL logger is silent at this pin; no keys, endpoints or packets logged. */
    status = result(wg_device_new(&value->device, tun, bind, NULL));
    if (status) { free(value); return status; }
    *out = value;
    return 0;
}
int wgc_engine_configure(struct wgc_engine_device *value, const wgc_engine_config *config) {
    if (!value || !config || !config->private_key || !config->peer_key || value->peer) return 2;
    wg_key_t private_key, peer_key, psk;
    memcpy(private_key.key, config->private_key, 32);
    memcpy(peer_key.key, config->peer_key, 32);
    memset(&psk, 0, sizeof(psk));
    if (config->preshared_key) memcpy(psk.key, config->preshared_key, 32);
    int status = result(wg_device_set_private_key(value->device, &private_key));
    if (!status) status = result(wg_device_add_peer(value->device, &peer_key,
        config->preshared_key ? &psk : NULL, &value->peer));
    sodium_memzero(&private_key, sizeof(private_key));
    sodium_memzero(&peer_key, sizeof(peer_key));
    sodium_memzero(&psk, sizeof(psk));
    if (status) return status;
    wg_endpoint_t endpoint = {0};
    uint8_t *port;
    if (config->family == 4) {
        endpoint.addr.sa4.sin_family = AF_INET;
        memcpy(&endpoint.addr.sa4.sin_addr, config->endpoint, 4);
        port = (uint8_t *)&endpoint.addr.sa4.sin_port;
    } else if (config->family == 6) {
        endpoint.addr.sa6.sin6_family = AF_INET6;
        memcpy(&endpoint.addr.sa6.sin6_addr, config->endpoint, 16);
        port = (uint8_t *)&endpoint.addr.sa6.sin6_port;
    } else return 2;
    port[0] = (uint8_t)(config->port >> 8); port[1] = (uint8_t)config->port;
    status = result(wg_peer_set_endpoint(value->peer, &endpoint));
    wg_device_disable_roaming(value->device);
    for (size_t i = 0; !status && i < config->prefix_count; ++i) {
        const wgc_engine_prefix *prefix = &config->prefixes[i];
        status = result(wg_peer_add_allowed_ip(value->peer, prefix->address, prefix->length,
            prefix->family == 4 ? AF_INET : AF_INET6));
    }
    if (!status) status = result(wg_peer_set_persistent_keepalive(value->peer, config->keepalive));
    return status;
}
int wgc_engine_up(struct wgc_engine_device *value) {
    if (!value || !value->peer) return 2;
    int status = result(wg_device_up(value->device));
    if (status) return status;
    /* up_locked ignores thread creation failures at the locked pin. Inspect
     * only after it returns, while control owns lifecycle; close unwinds them. */
    wg_device_t *device = value->device;
    if (!device->inline_crypto) {
        int expected = device->ncpu / 2 - 2;
        if (expected < 1) expected = 1;
        if (expected > 4) expected = 4;
        /* A failed RTC pthread_create leaves an initialized queue outside
         * num_send/num_recv. No worker can reference that slot; the pin's
         * down_locked only destroys counted queues before freeing the array. */
        if (device->rtc.num_send < expected && device->rtc.send[device->rtc.num_send].queue.items)
            wg_spsc_destroy(&device->rtc.send[device->rtc.num_send].queue);
        if (device->rtc.num_recv < expected && device->rtc.recv[device->rtc.num_recv].queue.items)
            wg_spsc_destroy(&device->rtc.recv[device->rtc.num_recv].queue);
        if (device->rtc.num_send != expected || device->rtc.num_recv != expected ||
            !device->workers.sequential_send_started || !device->workers.sequential_recv_started) return 1;
    }
    if (!device->workers.handshake_started || !device->workers.tun_reader_started ||
        !device->workers.udp_recv_started) return 1;
    return 0;
}
int wgc_engine_snapshot(struct wgc_engine_device *value, wgc_engine_stats *out) {
    if (!value || !out) return 2;
    wg_peer_stats_t stats = {0}; size_t count = 1;
    const int status = result(wg_device_get_peer_stats(value->device, &stats, &count));
    if (!status && count == 1) {
        out->transmitted = stats.tx_bytes; out->received = stats.rx_bytes;
        out->authenticated = stats.last_handshake_sec != 0 || stats.last_handshake_nsec != 0;
    }
    sodium_memzero(&stats, sizeof(stats));
    return status ? status : count == 1 ? 0 : 3;
}
void wgc_engine_cancel(struct wgc_engine_device *value) {
    if (!value) return;
    wg_device_t *device = value->device;
    device->tun.tun.cancel(device->tun.tun.ctx);
    device->net.bind.cancel(device->net.bind.ctx);
}
void wgc_engine_destroy(struct wgc_engine_device *value) {
    if (!value) return;
    /* Down joins workers and stops peer timers before secret erasure. */
    wgc_engine_cancel(value);
    (void)wg_device_down(value->device);
    if (value->peer) {
        sodium_memzero(value->peer->handshake.preshared_key, 32);
        sodium_memzero(value->peer->handshake.precomputed_static_static, 32);
        /* remove_all_peers loses references when its close-time calloc fails
         * at this pin. Retire our sole peer without allocating a list. */
        wg_key_t public_key;
        memcpy(public_key.key, value->peer->handshake.remote_static, 32);
        (void)wg_device_remove_peer(value->device, &public_key);
        sodium_memzero(&public_key, sizeof(public_key));
        value->peer = NULL;
    }
    sodium_memzero(value->device->static_identity.static_private, 32);
    wg_device_close(value->device);
    value->device = NULL; value->peer = NULL;
    sodium_memzero(value, sizeof(*value)); free(value);
    wg_cleanup();
}
