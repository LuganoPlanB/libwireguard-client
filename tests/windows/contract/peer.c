// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "peer.h"
#include <wireguard.h>
#include <sodium.h>
#include <winsock2.h>
#include <windows.h>
#include <string.h>
#include <lwip/init.h>
#include <lwip/ip4.h>
#include <lwip/netif.h>
#include <lwip/tcp.h>
#include <lwip/udp.h>
#include <lwip/priv/tcp_priv.h>
#include <lwip/timeouts.h>
int wgc_private_clock_initialize(void);
void wgc_private_clock_stop(void);
typedef struct ring { uint8_t bytes[256][1420]; int lengths[256]; unsigned head, size; } ring;
typedef struct context {
    SOCKET socket;
    HANDLE cancel, transmit, receive, network;
    CRITICAL_SECTION mutex;
    ring tx, rx;
    struct tcp_pcb* stream;
    int closing;
    int silent;
    contract_peer_report report;
} context;
static context peer;
static int push(ring* q, const void* bytes, int size) {
    if (size < 20 || size > 1420 || q->size == 256) return 0;
    unsigned slot = (q->head + q->size) % 256;
    memcpy(q->bytes[slot], bytes, (size_t)size); q->lengths[slot] = size; ++q->size; return 1;
}
static int pop(ring* q, void* bytes) {
    if (!q->size) return 0;
    int size = q->lengths[q->head]; memcpy(bytes, q->bytes[q->head], (size_t)size);
    q->head = (q->head + 1) % 256; --q->size; return size;
}
static int tun_read(void* pointer, uint8_t** bytes, int* sizes, int count, int offset) {
    context* self = pointer; if (count < 1 || offset < 0) return -1;
    HANDLE waits[2] = {self->cancel, self->transmit};
    for (;;) {
        if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) return 0;
        EnterCriticalSection(&self->mutex);
        if (self->tx.size) {
            int length = self->tx.lengths[self->tx.head];
            if (sizes[0] < offset || sizes[0] - offset < length) { LeaveCriticalSection(&self->mutex); return -1; }
            sizes[0] = pop(&self->tx, bytes[0] + offset);
            if (!self->tx.size) ResetEvent(self->transmit);
            LeaveCriticalSection(&self->mutex); return 1;
        }
        ResetEvent(self->transmit); LeaveCriticalSection(&self->mutex);
    }
}
static int tun_write(void* pointer, uint8_t** bytes, const int* sizes, int count, int offset) {
    context* self = pointer; EnterCriticalSection(&self->mutex);
    for (int i = 0; i < count; ++i)
        if (offset < 0 || sizes[i] < offset || !push(&self->rx, bytes[i] + offset, sizes[i] - offset)) ++self->report.rx_drops;
    if (self->rx.size) SetEvent(self->receive);
    LeaveCriticalSection(&self->mutex); return count;
}
static void cancel(void* pointer) { SetEvent(((context*)pointer)->cancel); }
static void nothing(void* pointer) { (void)pointer; }
static int mtu(void* pointer) { (void)pointer; return 1420; }
static int batch(void* pointer) { (void)pointer; return 1; }
static const char* name(void* pointer) { (void)pointer; return "contract-peer"; }
static int open_bind(void* pointer, uint16_t port) { (void)pointer; (void)port; return 0; }
static int send_bind(void* pointer, uint8_t** bytes, int* sizes, int count, const wg_endpoint_t* endpoint) {
    context* self = pointer;
    if (!endpoint || endpoint->addr.sa.sa_family != AF_INET ||
        ntohl(endpoint->addr.sa4.sin_addr.s_addr) != INADDR_LOOPBACK || !endpoint->addr.sa4.sin_port) return -1;
    for (int i = 0; i < count; ++i)
        if (sendto(self->socket, (const char*)bytes[i], sizes[i], 0, &endpoint->addr.sa, sizeof(endpoint->addr.sa4)) != sizes[i]) return -1;
    return 0;
}
static int receive_bind(void* pointer, uint8_t** bytes, int* sizes, int count, wg_endpoint_t* endpoints) {
    context* self = pointer; if (count < 1) return -1;
    HANDLE waits[2] = {self->cancel, self->network};
    for (;;) {
        if (WaitForMultipleObjects(2, waits, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) return -1;
        WSANETWORKEVENTS events;
        if (WSAEnumNetworkEvents(self->socket, self->network, &events) != 0) return -1;
        memset(&endpoints[0], 0, sizeof(endpoints[0])); int length = sizeof(endpoints[0].addr.sa4);
        int size = recvfrom(self->socket, (char*)bytes[0], 2048, 0, &endpoints[0].addr.sa, &length);
        if (size > 0) {
            if (endpoints[0].addr.sa.sa_family != AF_INET || ntohl(endpoints[0].addr.sa4.sin_addr.s_addr) != INADDR_LOOPBACK) return -1;
            if (self->silent) continue;
            sizes[0] = size; return 1;
        }
        if (WSAGetLastError() != WSAEWOULDBLOCK) return -1;
    }
}
static err_t output(struct netif* device, struct pbuf* packet, const ip4_addr_t* destination) {
    (void)destination; context* self = device->state; uint8_t bytes[1420];
    if (packet->tot_len > sizeof(bytes) || pbuf_copy_partial(packet, bytes, packet->tot_len, 0) != packet->tot_len) return ERR_BUF;
    EnterCriticalSection(&self->mutex);
    int accepted = push(&self->tx, bytes, packet->tot_len);
    if (accepted) SetEvent(self->transmit); else ++self->report.tx_refused;
    LeaveCriticalSection(&self->mutex); return (err_t)(accepted ? ERR_OK : ERR_MEM);
}
static err_t netif_initialize(struct netif* device) {
    device->name[0] = 'c'; device->name[1] = 'p'; device->mtu = 1420; device->output = output; return ERR_OK;
}
static void stream_error(void* pointer, err_t error) { (void)error; ((context*)pointer)->stream = NULL; }
static void finish_stream(context* self, struct tcp_pcb* pcb) {
    if (!self->closing || self->report.echo_acked != self->report.echo_queued) return;
    if (tcp_close(pcb) == ERR_OK) { self->stream = NULL; self->closing = 0; }
}
static err_t sent(void* pointer, struct tcp_pcb* pcb, u16_t length) {
    context* self = pointer; self->report.echo_acked += length; finish_stream(self, pcb); return ERR_OK;
}
static err_t poll_stream(void* pointer, struct tcp_pcb* pcb) { finish_stream(pointer, pcb); return ERR_OK; }
static err_t echo(void* pointer, struct tcp_pcb* pcb, struct pbuf* packet, err_t error) {
    context* self = pointer; if (error != ERR_OK) return error;
    if (!packet) { self->closing = 1; ++self->report.eof_seen; finish_stream(self, pcb); return ERR_OK; }
    uint8_t bytes[TCP_WND]; if (packet->tot_len > sizeof(bytes)) return ERR_MEM;
    pbuf_copy_partial(packet, bytes, packet->tot_len, 0);
    error = tcp_write(pcb, bytes, packet->tot_len, TCP_WRITE_FLAG_COPY);
    if (error != ERR_OK) return error;
    self->report.echo_queued += packet->tot_len;
    tcp_recved(pcb, packet->tot_len); pbuf_free(packet); (void)tcp_output(pcb); return ERR_OK;
}
static err_t accept_stream(void* pointer, struct tcp_pcb* pcb, err_t error) {
    context* self = pointer; if (error != ERR_OK) return error;
    self->stream = pcb; self->closing = 0;
    tcp_arg(pcb, self); tcp_recv(pcb, echo); tcp_sent(pcb, sent); tcp_poll(pcb, poll_stream, 2); tcp_err(pcb, stream_error); return ERR_OK;
}
static void echo_udp(void* pointer, struct udp_pcb* pcb, struct pbuf* packet, const ip_addr_t* address, u16_t port) {
    (void)pointer; (void)udp_sendto(pcb, packet, address, port); pbuf_free(packet);
}
static DWORD WINAPI stop_reader(void* pointer) {
    if (WaitForSingleObject(peer.cancel, 0) == WAIT_OBJECT_0) return 0;
    uint8_t byte; DWORD count; (void)ReadFile(pointer, &byte, 1, &count, NULL); SetEvent(peer.cancel); return 0;
}
static int read_exact(HANDLE handle, void* pointer, DWORD length) {
    uint8_t* bytes = pointer;
    while (length) { DWORD count; if (!ReadFile(handle, bytes, length, &count, NULL) || !count) return 0; bytes += count; length -= count; }
    return 1;
}
int main(void) {
    int result = 1, clock_started = 0, interface_added = 0, ready = 0; WSADATA startup; wg_device_t* device = NULL;
    HANDLE stopper = NULL; struct tcp_pcb* listener = NULL; struct udp_pcb* datagram = NULL; struct netif interface;
    contract_peer_profile profile; memset(&profile, 0, sizeof(profile));
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE), pipe_output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!read_exact(input, &profile, sizeof(profile)) || WSAStartup(MAKEWORD(2, 2), &startup) != 0) { sodium_memzero(&profile, sizeof(profile)); return 1; }
    peer.socket = INVALID_SOCKET; InitializeCriticalSection(&peer.mutex);
    peer.silent = profile.silent != 0;
    peer.cancel = CreateEventW(NULL, TRUE, FALSE, NULL); peer.transmit = CreateEventW(NULL, TRUE, FALSE, NULL);
    peer.receive = CreateEventW(NULL, TRUE, FALSE, NULL); peer.network = WSACreateEvent(); peer.socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in local = {0}; local.sin_family = AF_INET; local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (!peer.cancel || !peer.transmit || !peer.receive || peer.network == WSA_INVALID_EVENT || peer.socket == INVALID_SOCKET ||
        bind(peer.socket, (struct sockaddr*)&local, sizeof(local)) != 0 || WSAEventSelect(peer.socket, peer.network, FD_READ | FD_CLOSE) != 0) goto cleanup;
    int length = sizeof(local); if (getsockname(peer.socket, (struct sockaddr*)&local, &length) != 0 || ntohl(local.sin_addr.s_addr) != INADDR_LOOPBACK) goto cleanup;
    wg_tun_ops_t tun = {.read = tun_read, .write = tun_write, .mtu = mtu, .name = name, .batch_size = batch, .cancel = cancel, .close = nothing, .ctx = &peer};
    wg_bind_ops_t outer = {.open = open_bind, .close = nothing, .send = send_bind, .recv = receive_bind, .batch_size = batch, .cancel = cancel, .ctx = &peer};
    wg_key_t private_key, client_key, psk; memcpy(private_key.key, profile.private_key, 32); memcpy(client_key.key, profile.client_public, 32); memcpy(psk.key, profile.psk, 32);
    wg_peer_t* client = NULL; const uint8_t client_ip[4] = {10, 77, 0, 2};
    int okay = wg_init() == WG_OK && wg_device_new(&device, &tun, &outer, NULL) == WG_OK &&
        wg_device_set_private_key(device, &private_key) == WG_OK && wg_device_add_peer(device, &client_key, profile.use_psk ? &psk : NULL, &client) == WG_OK &&
        wg_peer_add_allowed_ip(client, client_ip, 32, AF_INET) == WG_OK && wg_device_up(device) == WG_OK;
    sodium_memzero(&private_key, sizeof(private_key)); sodium_memzero(&client_key, sizeof(client_key)); sodium_memzero(&psk, sizeof(psk));
    if (!okay || wgc_private_clock_initialize() != 0) goto cleanup;
    clock_started = 1; lwip_init(); ip4_addr_t ip, mask, gateway;
    IP4_ADDR(&ip, 10, 77, 0, 1); IP4_ADDR(&mask, 255, 255, 255, 255); IP4_ADDR(&gateway, 0, 0, 0, 0);
    if (!netif_add(&interface, &ip, &mask, &gateway, &peer, netif_initialize, ip4_input)) goto cleanup;
    interface_added = 1; netif_set_default(&interface); netif_set_up(&interface); netif_set_link_up(&interface);
    listener = tcp_new(); if (!listener || tcp_bind(listener, IP_ADDR_ANY, 7) != ERR_OK) goto cleanup;
    listener = tcp_listen(listener); if (!listener) goto cleanup; tcp_arg(listener, &peer); tcp_accept(listener, accept_stream);
    datagram = udp_new(); if (!datagram || udp_bind(datagram, IP_ADDR_ANY, 7) != ERR_OK) goto cleanup; udp_recv(datagram, echo_udp, &peer);
    stopper = CreateThread(NULL, 0, stop_reader, input, 0, NULL); if (!stopper) goto cleanup;
    uint16_t port = ntohs(local.sin_port); DWORD count;
    if (!WriteFile(pipe_output, &port, sizeof(port), &count, NULL) || count != sizeof(port)) goto cleanup;
    ready = 1;
    for (;;) {
        uint8_t bytes[1420]; EnterCriticalSection(&peer.mutex); int size = pop(&peer.rx, bytes);
        if (!peer.rx.size) ResetEvent(peer.receive); LeaveCriticalSection(&peer.mutex);
        if (size) {
            struct pbuf* packet = pbuf_alloc(PBUF_RAW, (u16_t)size, PBUF_RAM);
            if (packet) { pbuf_take(packet, bytes, (u16_t)size); if (ip4_input(packet, &interface) != ERR_OK) pbuf_free(packet); }
            else ++peer.report.alloc_failures;
        }
        sys_check_timeouts(); if (WaitForSingleObject(peer.cancel, 0) == WAIT_OBJECT_0) break;
        if (size) continue;
        HANDLE waits[2] = {peer.cancel, peer.receive};
        DWORD observed = WaitForMultipleObjects(2, waits, FALSE, sys_timeouts_sleeptime());
        if (observed == WAIT_OBJECT_0) break;
        if (observed != WAIT_OBJECT_0 + 1 && observed != WAIT_TIMEOUT) goto cleanup;
    }
    result = 0;
cleanup:
    sodium_memzero(&profile, sizeof(profile)); if (peer.cancel) SetEvent(peer.cancel);
    if (stopper) {
        unsigned attempt;
        for (attempt = 0; attempt < 20 && WaitForSingleObject(stopper, 0) != WAIT_OBJECT_0; ++attempt) {
            (void)CancelSynchronousIo(stopper); (void)WaitForSingleObject(stopper, 100);
        }
        if (WaitForSingleObject(stopper, 0) != WAIT_OBJECT_0) result = 1;
        CloseHandle(stopper);
    }
    if (device) { (void)wg_device_down(device); wg_device_close(device); }
    if (clock_started) {
        if (peer.stream) { peer.report.send_window = peer.stream->snd_wnd; peer.report.retransmits = peer.stream->nrtx;
            for (struct tcp_seg* s = peer.stream->unacked; s; s = s->next) peer.report.unacked_bytes += s->len;
            for (struct tcp_seg* s = peer.stream->unsent; s; s = s->next) peer.report.unsent_bytes += s->len; }
        if (listener) (void)tcp_close(listener); if (datagram) udp_remove(datagram);
        while (tcp_active_pcbs) { tcp_arg(tcp_active_pcbs, NULL); tcp_err(tcp_active_pcbs, NULL); tcp_abort(tcp_active_pcbs); }
        while (tcp_tw_pcbs) tcp_abort(tcp_tw_pcbs);
        if (interface_added) netif_remove(&interface); wgc_private_clock_stop();
    }
    if (ready) { DWORD written = 0;
        if (!WriteFile(pipe_output, &peer.report, sizeof(peer.report), &written, NULL) || written != sizeof(peer.report)) result = 1; }
    if (peer.socket != INVALID_SOCKET) closesocket(peer.socket); if (peer.network != WSA_INVALID_EVENT) WSACloseEvent(peer.network);
    if (peer.receive) CloseHandle(peer.receive); if (peer.transmit) CloseHandle(peer.transmit); if (peer.cancel) CloseHandle(peer.cancel);
    DeleteCriticalSection(&peer.mutex); wg_cleanup(); WSACleanup(); return result;
}
