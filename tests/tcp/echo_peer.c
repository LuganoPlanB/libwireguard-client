// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "echo_peer.h"
#include "vendor_prefix.h"
#include "wireguard.h"
#include "lwip/init.h"
#include "lwip/ip4.h"
#include "lwip/netif.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"
#include "lwip/timeouts.h"
#include <sodium.h>
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <string.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
int wgc_private_clock_initialize(void);
void wgc_private_clock_stop(void);

/* Test-only independent process. Only this main thread calls lwIP. Engine
 * callbacks exchange copied packets in finite queues, with cancellation. */
typedef struct ring {
    uint8_t data[64][1420]; int lengths[64]; unsigned head, size;
} ring;
typedef struct context {
    int socket, wake[2], cancelled;
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    ring tx, rx;
    int reorder, held_size, reordered;
    int tiny_window, window_packets;
    int reset_on_data, pair_synacks, paired, synack_size, finish_on_data;
    uint16_t synack_port;
    uint8_t synack[1420];
    uint8_t held[1420];
    struct tcp_pcb *finish_pending;
    unsigned long long rx_packets, rx_drops, tx_packets, tx_refused;
    unsigned rx_peak, tx_peak, allocation_failures;
} context;
static int push(ring *queue, const uint8_t *bytes, int size) {
    if (queue->size == 64 || size < 20 || size > 1420) return 0;
    unsigned slot = (queue->head + queue->size) % 64;
    memcpy(queue->data[slot], bytes, (size_t)size); queue->lengths[slot] = size; ++queue->size; return 1;
}
static int pop(ring *queue, uint8_t *bytes) {
    if (!queue->size) return 0;
    int size = queue->lengths[queue->head]; memcpy(bytes, queue->data[queue->head], (size_t)size);
    queue->head = (queue->head + 1) % 64; --queue->size; return size;
}
static void cancel(void *opaque) {
    context *self = opaque;
    pthread_mutex_lock(&self->mutex); self->cancelled = 1;
    pthread_cond_broadcast(&self->ready); pthread_mutex_unlock(&self->mutex);
    uint8_t byte = 0;
    ssize_t written;
    do { written = write(self->wake[1], &byte, 1); } while (written < 0 && errno == EINTR);
    if (written != 1) _exit(1); /* A failed wake would hang the test peer. */
}
static int tun_read(void *opaque, uint8_t **bytes, int *sizes, int count, int offset) {
    context *self = opaque; if (count < 1) return -1;
    pthread_mutex_lock(&self->mutex);
    while (!self->cancelled && !self->tx.size) pthread_cond_wait(&self->ready, &self->mutex);
    if (self->cancelled) { pthread_mutex_unlock(&self->mutex); return 0; }
    sizes[0] = pop(&self->tx, bytes[0] + offset);
    pthread_mutex_unlock(&self->mutex); return 1;
}
static int tun_write(void *opaque, uint8_t **bytes, const int *sizes, int count, int offset) {
    context *self = opaque; pthread_mutex_lock(&self->mutex);
    for (int i = 0; i < count; ++i) {
        ++self->rx_packets;
        if (!push(&self->rx, bytes[i] + offset, sizes[i] - offset)) ++self->rx_drops;
        if (self->rx.size > self->rx_peak) self->rx_peak = self->rx.size;
    }
    pthread_mutex_unlock(&self->mutex); return count;
}
static void nothing(void *opaque) { (void)opaque; }
static int mtu(void *opaque) { (void)opaque; return 1420; }
static int batch(void *opaque) { (void)opaque; return 1; }
static const char *name(void *opaque) { (void)opaque; return "tcp-echo-peer"; }
static int open_bind(void *opaque, uint16_t port) { (void)opaque; (void)port; return 0; }
static int send_bind(void *opaque, uint8_t **bytes, int *sizes, int count, const wg_endpoint_t *endpoint) {
    context *self = opaque;
    for (int i = 0; i < count; ++i)
        if (sendto(self->socket, bytes[i], (size_t)sizes[i], 0, &endpoint->addr.sa, sizeof(endpoint->addr.sa4)) != sizes[i]) return -1;
    return 0;
}
static int recv_bind(void *opaque, uint8_t **bytes, int *sizes, int count, wg_endpoint_t *endpoint) {
    context *self = opaque; if (count < 1) return -1;
    struct pollfd waits[2] = {{self->socket, POLLIN, 0}, {self->wake[0], POLLIN, 0}};
    int result; do { result = poll(waits, 2, -1); } while (result < 0 && errno == EINTR);
    if (result <= 0 || waits[1].revents) return -1;
    memset(endpoint, 0, sizeof(*endpoint)); socklen_t size = sizeof(endpoint->addr.sa4);
    ssize_t length = recvfrom(self->socket, bytes[0], 2048, 0, &endpoint->addr.sa, &size);
    if (length <= 0) return -1;
    sizes[0] = (int)length; return 1;
}
static err_t output(struct netif *device, struct pbuf *packet, const ip4_addr_t *target) {
    (void)target; context *self = device->state; uint8_t bytes[1420];
    if (packet->tot_len > sizeof(bytes) || pbuf_copy_partial(packet, bytes, packet->tot_len, 0) != packet->tot_len) return ERR_BUF;
    if (self->tiny_window && packet->tot_len >= 40 && bytes[9] == 6) {
        /* Test peer advertises a conservative 512-byte receive window. Recompute
         * the ordinary TCP Internet checksum on the copied test packet only. */
        unsigned ip = (unsigned)(bytes[0] & 15) * 4;
        if (ip + 20 <= packet->tot_len) {
            unsigned length = packet->tot_len - ip;
            bytes[ip + 14] = 2; bytes[ip + 15] = 0;
            bytes[ip + 16] = bytes[ip + 17] = 0;
            uint32_t sum = 6 + length;
            for (unsigned i = 12; i < 20; i += 2) sum += ((unsigned)bytes[i] << 8) | bytes[i + 1];
            for (unsigned i = 0; i < length; i += 2)
                sum += ((unsigned)bytes[ip + i] << 8) | (i + 1 < length ? bytes[ip + i + 1] : 0);
            while (sum >> 16) sum = (sum & 65535) + (sum >> 16);
            sum = (~sum) & 65535; bytes[ip + 16] = (uint8_t)(sum >> 8); bytes[ip + 17] = (uint8_t)sum;
            ++self->window_packets;
        }
    }
    pthread_mutex_lock(&self->mutex); int accepted = push(&self->tx, bytes, packet->tot_len);
    if (self->pair_synacks && !self->paired && packet->tot_len >= 40 && bytes[9] == 6 && (bytes[33] & 0x12) == 0x12) {
        uint16_t port = (uint16_t)(((unsigned)bytes[22] << 8) | bytes[23]);
        if (accepted) --self->tx.size;
        if (!self->synack_size) {
            memcpy(self->synack, bytes, packet->tot_len); self->synack_size = packet->tot_len; self->synack_port = port; accepted = 1;
        } else if (port == self->synack_port) {
            accepted = 1; /* A retransmit of the held SYN-ACK is not the second dial. */
        } else {
            accepted = push(&self->tx, self->synack, self->synack_size) && push(&self->tx, bytes, packet->tot_len);
            self->synack_size = 0; self->paired = 1;
        }
    }
    if (self->reorder && !self->reordered && packet->tot_len > 40 && bytes[9] == 6) {
        unsigned headers = (unsigned)(bytes[0] & 15) * 4 + (unsigned)(bytes[32] >> 4) * 4;
        if (packet->tot_len > headers) {
            /* Remove this packet from the test TX ring. First data waits until
             * the next data packet has been queued, then follows it. */
            if (accepted) --self->tx.size;
            if (!self->held_size) {
                memcpy(self->held, bytes, packet->tot_len); self->held_size = packet->tot_len; accepted = 1;
            } else {
                accepted = push(&self->tx, bytes, packet->tot_len) && push(&self->tx, self->held, self->held_size);
                self->held_size = 0; self->reordered = 1;
            }
        }
    }
    ++self->tx_packets; if (!accepted) ++self->tx_refused;
    if (self->tx.size > self->tx_peak) self->tx_peak = self->tx.size;
    pthread_cond_signal(&self->ready); pthread_mutex_unlock(&self->mutex); return accepted ? ERR_OK : ERR_MEM;
}
static err_t echo_netif_initialize(struct netif *device) {
    device->name[0] = 'e'; device->name[1] = 'p'; device->mtu = 1420; device->output = output; return ERR_OK;
}
static err_t echo(void *opaque, struct tcp_pcb *pcb, struct pbuf *packet, err_t error) {
    context *self = opaque; if (error != ERR_OK) return error;
    if (!packet) { if (self->finish_pending == pcb) self->finish_pending = NULL; (void)tcp_close(pcb); return ERR_OK; }
    if (self->reset_on_data) { pbuf_free(packet); tcp_abort(pcb); return ERR_ABRT; }
    uint8_t bytes[TCP_WND]; if (packet->tot_len > sizeof(bytes)) return ERR_MEM;
    pbuf_copy_partial(packet, bytes, packet->tot_len, 0);
    error = tcp_write(pcb, bytes, packet->tot_len, TCP_WRITE_FLAG_COPY);
    if (error != ERR_OK) return error;
    tcp_recved(pcb, packet->tot_len); pbuf_free(packet); (void)tcp_output(pcb);
    if (self->finish_on_data == 1) self->finish_pending = pcb;
    else if (self->finish_on_data == 2) (void)tcp_shutdown(pcb, 0, 1);
    return ERR_OK;
}
static err_t accept_echo(void *opaque, struct tcp_pcb *pcb, err_t error) {
    if (error != ERR_OK) return error;
    tcp_arg(pcb, opaque); tcp_recv(pcb, echo); return ERR_OK;
}
int echo_peer_run(const test_identity *server, const uint8_t client_public[32], int ready, int stop, int reorder) {
    context self; memset(&self, 0, sizeof(self)); self.socket = -1; self.wake[0] = self.wake[1] = -1;
    self.reorder = reorder & 1; self.tiny_window = (reorder & 2) != 0;
    self.reset_on_data = (reorder & 4) != 0; self.pair_synacks = (reorder & 8) != 0;
    self.finish_on_data = (reorder & 16) ? 1 : (reorder & 32) ? 2 : 0;
    pthread_mutex_init(&self.mutex, NULL); pthread_cond_init(&self.ready, NULL);
    wg_device_t *device = NULL; int result = 1;
    self.socket = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (self.socket < 0 || pipe(self.wake) || bind(self.socket, (struct sockaddr *)&local, sizeof(local))) goto cleanup;
    socklen_t length = sizeof(local); if (getsockname(self.socket, (struct sockaddr *)&local, &length)) goto cleanup;
    wg_tun_ops_t tun = {.read = tun_read, .write = tun_write, .mtu = mtu, .name = name,
        .batch_size = batch, .cancel = cancel, .close = nothing, .ctx = &self};
    wg_bind_ops_t outer = {.open = open_bind, .close = nothing, .send = send_bind, .recv = recv_bind,
        .batch_size = batch, .cancel = cancel, .ctx = &self};
    wg_key_t private_key, public_key; wg_peer_t *peer = NULL; uint8_t client[4] = {10,77,0,2};
    memcpy(private_key.key, server->private_key, 32); memcpy(public_key.key, client_public, 32);
    int okay = wg_init() == WG_OK && wg_device_new(&device, &tun, &outer, NULL) == WG_OK &&
        wg_device_set_private_key(device, &private_key) == WG_OK &&
        wg_device_add_peer(device, &public_key, NULL, &peer) == WG_OK &&
        wg_peer_add_allowed_ip(peer, client, 32, AF_INET) == WG_OK && wg_device_up(device) == WG_OK;
    sodium_memzero(&private_key, sizeof(private_key)); sodium_memzero(&public_key, sizeof(public_key));
    if (!okay) goto cleanup;
    if (wgc_private_clock_initialize() != 0) goto cleanup;
    lwip_init(); struct netif interface; ip4_addr_t ip, mask, gateway;
    IP4_ADDR(&ip,10,77,0,1); IP4_ADDR(&mask,255,255,255,255); IP4_ADDR(&gateway,0,0,0,0);
    if (!netif_add(&interface, &ip, &mask, &gateway, &self, echo_netif_initialize, ip4_input)) goto cleanup;
    netif_set_default(&interface); netif_set_up(&interface); netif_set_link_up(&interface);
    struct tcp_pcb *listener = tcp_new(); if (!listener || tcp_bind(listener, IP_ADDR_ANY, 8079) != ERR_OK) goto cleanup;
    listener = tcp_listen(listener); if (!listener) goto cleanup; tcp_arg(listener, &self); tcp_accept(listener, accept_echo);
    uint16_t port = ntohs(local.sin_port); if (write(ready, &port, sizeof(port)) != sizeof(port)) goto cleanup;
    close(ready); ready = -1;
    for (;;) {
        struct pollfd stopping = {stop, POLLIN, 0}; if (poll(&stopping, 1, 2) != 0) break;
        uint8_t bytes[1420]; pthread_mutex_lock(&self.mutex); int size = pop(&self.rx, bytes); pthread_mutex_unlock(&self.mutex);
        if (size) {
            struct pbuf *packet = pbuf_alloc(PBUF_RAW, (u16_t)size, PBUF_RAM);
            if (packet) { pbuf_take(packet, bytes, (u16_t)size); if (ip4_input(packet, &interface) != ERR_OK) pbuf_free(packet); }
            else ++self.allocation_failures;
            // tcp_output inside a receive callback defers until input returns.
            // This mode sends a separate FIN after that real payload flush.
            if (self.finish_pending) {
                struct tcp_pcb *finished = self.finish_pending; self.finish_pending = NULL;
                (void)tcp_shutdown(finished, 0, 1);
            }
        }
        sys_check_timeouts();
    }
    for (struct tcp_pcb *pcb = tcp_active_pcbs; pcb; pcb = pcb->next) {
        fprintf(stderr, "peer_port=%u client_port=%u peer_state=%u snd_buf=%u snd_queued=%u receive_window=%u send_window=%u refused=%u unsent=%u unacked=%u persist=%u rto=%u nrtx=%u\n",
            (unsigned)pcb->local_port, (unsigned)pcb->remote_port,
            (unsigned)pcb->state, (unsigned)pcb->snd_buf, (unsigned)pcb->snd_queuelen, (unsigned)pcb->rcv_wnd,
            (unsigned)pcb->snd_wnd, pcb->refused_data ? (unsigned)pcb->refused_data->tot_len : 0,
            pcb->unsent ? (unsigned)pcb->unsent->len : 0U, pcb->unacked ? (unsigned)pcb->unacked->len : 0U, (unsigned)pcb->persist_backoff, (unsigned)pcb->rto, (unsigned)pcb->nrtx);
    }
    pthread_mutex_lock(&self.mutex);
    fprintf(stderr, "peer_rx_packets=%llu rx_drops=%llu rx_peak=%u tx_packets=%llu tx_refused=%llu tx_peak=%u alloc_failures=%u\n",
        self.rx_packets, self.rx_drops, self.rx_peak, self.tx_packets, self.tx_refused, self.tx_peak, self.allocation_failures);
    pthread_mutex_unlock(&self.mutex);
    result = (self.reorder && !self.reordered) || (self.tiny_window && !self.window_packets) || (self.pair_synacks && !self.paired) ? 2 : 0;
cleanup:
    if (device) wg_device_close(device);
    wgc_private_clock_stop();
    if (self.socket >= 0) close(self.socket);
    if (self.wake[0] >= 0) close(self.wake[0]);
    if (self.wake[1] >= 0) close(self.wake[1]);
    if (ready >= 0) close(ready);
    close(stop); pthread_cond_destroy(&self.ready); pthread_mutex_destroy(&self.mutex); return result;
}
