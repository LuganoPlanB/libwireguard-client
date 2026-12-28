// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "peer.h"
#include "vendor_prefix.h"
#include "wireguard.h"
#include <sodium.h>
#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>

typedef struct peer_context { int socket, wake[2]; } peer_context;
int test_identity_generate(test_identity *value) {
    if (sodium_init() < 0) return -1;
    randombytes_buf(value->private_key, 32);
    return crypto_scalarmult_curve25519_base(value->public_key, value->private_key);
}
void test_identity_wipe(void *value, unsigned long size) { sodium_memzero(value, size); }
static int wait_fd(int fd, int cancel) {
    struct pollfd waits[2] = {{fd, POLLIN, 0}, {cancel, POLLIN, 0}};
    int result;
    do { result = poll(waits, 2, -1); } while (result < 0 && errno == EINTR);
    return result > 0 && !waits[1].revents && (waits[0].revents & POLLIN);
}
static int tun_read(void *context, uint8_t **bufs, int *sizes, int count, int offset) {
    peer_context *peer = context;
    (void)bufs; (void)sizes; (void)count; (void)offset;
    (void)wait_fd(peer->wake[0], peer->wake[0]); return 0;
}
static int tun_write(void *context, uint8_t **bufs, const int *sizes, int count, int offset) {
    (void)context; (void)bufs; (void)sizes; (void)offset; return count;
}
static void cancel(void *context) {
    peer_context *peer = context;
    uint8_t byte = 0;
    ssize_t written;
    do { written = write(peer->wake[1], &byte, 1); } while (written < 0 && errno == EINTR);
    if (written != 1) _exit(1); /* A failed wake would hang the test peer. */
}
static void nothing(void *context) { (void)context; }
static int mtu(void *context) { (void)context; return 1420; }
static const char *name(void *context) { (void)context; return "disposable-peer"; }
static int batch(void *context) { (void)context; return 1; }
static int open_bind(void *context, uint16_t port) { (void)context; (void)port; return 0; }
static int send_bind(void *context, uint8_t **bufs, int *sizes, int count, const wg_endpoint_t *endpoint) {
    peer_context *peer = context;
    if (!endpoint || endpoint->addr.sa.sa_family != AF_INET) return -1;
    for (int i = 0; i < count; ++i)
        if (sendto(peer->socket, bufs[i], (size_t)sizes[i], 0, &endpoint->addr.sa, sizeof(endpoint->addr.sa4)) != sizes[i]) return -1;
    return 0;
}
static int receive_bind(void *context, uint8_t **bufs, int *sizes, int count, wg_endpoint_t *endpoints) {
    peer_context *peer = context;
    if (count < 1 || !wait_fd(peer->socket, peer->wake[0])) return -1;
    memset(&endpoints[0], 0, sizeof(endpoints[0]));
    socklen_t length = sizeof(endpoints[0].addr.sa4);
    /* The fixture only accepts bounded ordinary handshake/keepalive frames. */
    const ssize_t size = recvfrom(peer->socket, bufs[0], 2048, 0, &endpoints[0].addr.sa, &length);
    if (size <= 0) return -1;
    sizes[0] = (int)size; return 1;
}
int test_peer_run(const test_identity *server, const uint8_t client_public[32],
                  const uint8_t *psk, int ready_fd, int stop_fd, int silent) {
    peer_context context = {.socket = -1, .wake = {-1, -1}};
    wg_device_t *device = NULL;
    int result = 1;
    context.socket = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in local = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
    if (context.socket < 0 || pipe(context.wake) != 0 ||
        bind(context.socket, (struct sockaddr *)&local, sizeof(local)) != 0) goto cleanup;
    socklen_t size = sizeof(local);
    if (getsockname(context.socket, (struct sockaddr *)&local, &size) != 0) goto cleanup;
    if (!silent) {
        wg_tun_ops_t tun = {.read = tun_read, .write = tun_write, .mtu = mtu, .name = name,
            .batch_size = batch, .cancel = cancel, .close = nothing, .ctx = &context};
        wg_bind_ops_t outer = {.open = open_bind, .close = nothing, .send = send_bind,
            .recv = receive_bind, .batch_size = batch, .cancel = cancel, .ctx = &context};
        wg_key_t private_key, public_key, preshared;
        memcpy(private_key.key, server->private_key, 32); memcpy(public_key.key, client_public, 32);
        memset(&preshared, 0, sizeof(preshared)); if (psk) memcpy(preshared.key, psk, 32);
        wg_peer_t *peer = NULL;
        const uint8_t client_ip[4] = {10, 77, 0, 2};
        int okay = wg_init() == WG_OK && wg_device_new(&device, &tun, &outer, NULL) == WG_OK &&
            wg_device_set_private_key(device, &private_key) == WG_OK &&
            wg_device_add_peer(device, &public_key, psk ? &preshared : NULL, &peer) == WG_OK &&
            wg_peer_add_allowed_ip(peer, client_ip, 32, AF_INET) == WG_OK && wg_device_up(device) == WG_OK;
        sodium_memzero(&private_key, sizeof(private_key)); sodium_memzero(&public_key, sizeof(public_key));
        sodium_memzero(&preshared, sizeof(preshared));
        if (!okay) goto cleanup;
    }
    const uint16_t port = ntohs(local.sin_port);
    if (write(ready_fd, &port, sizeof(port)) != sizeof(port)) goto cleanup;
    close(ready_fd); ready_fd = -1;
    uint8_t byte; while (read(stop_fd, &byte, 1) < 0 && errno == EINTR) {}
    result = 0;
cleanup:
    if (device) wg_device_close(device);
    if (context.socket >= 0) close(context.socket);
    if (context.wake[0] >= 0) close(context.wake[0]);
    if (context.wake[1] >= 0) close(context.wake[1]);
    if (ready_fd >= 0) close(ready_fd);
    close(stop_fd);
    return result;
}
