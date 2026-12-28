// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include <wireguard.h>
#include <sodium.h>
#include <lwip/init.h>
#include <lwip/pbuf.h>
#include <string.h>
#define WGC_CONSUMER_DECLARATIONS_ONLY
#include "consumer_probe.h"

_Static_assert(_Generic(&wg_init, wgc_probe_engine_status (*)(void): 1, default: 0),
               "Archive consumer wg_init result must match locked engine ABI");

#if !NO_SYS || !LWIP_UDP || LWIP_SOCKET || LWIP_NETCONN || LWIP_ARP || LWIP_ETHERNET || LWIP_DNS || \
    LWIP_DHCP || LWIP_AUTOIP || LWIP_IGMP || !LWIP_IPV6 || LWIP_RAW || \
    LWIP_SNMP || LWIP_MDNS_RESPONDER || IP_FRAG || IP_REASSEMBLY || IP_FORWARD
#error Unapproved lwIP module enabled
#endif
#if LWIP_IPV6_AUTOCONFIG || LWIP_IPV6_SEND_ROUTER_SOLICIT || LWIP_IPV6_DUP_DETECT_ATTEMPTS || \
    LWIP_IPV6_MLD || LWIP_IPV6_DHCP6 || LWIP_IPV6_FORWARD || LWIP_IPV6_FRAG || LWIP_IPV6_REASS
#error IPv6 must remain static, unicast and unfragmented
#endif

/* Down-device ownership only: no standard bind, test channel, peer or socket. */
static int closed;
static int read_packet(void *ctx, uint8_t **bufs, int *sizes, int count, int offset)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)offset; return -1; }
static int write_packet(void *ctx, uint8_t **bufs, const int *sizes, int count, int offset)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)offset; return -1; }
static int mtu(void *ctx) { (void)ctx; return 1420; }
static const char *name(void *ctx) { (void)ctx; return "private-init-smoke"; }
static int batch(void *ctx) { (void)ctx; return 1; }
static void close_adapter(void *ctx) { (void)ctx; ++closed; }
static void cancel_adapter(void *ctx) { (void)ctx; }
static int open_bind(void *ctx, uint16_t port) { (void)ctx; (void)port; return 0; }
static int send_packet(void *ctx, uint8_t **bufs, int *sizes, int count, const wg_endpoint_t *ep)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)ep; return -1; }
static int receive_packet(void *ctx, uint8_t **bufs, int *sizes, int count, wg_endpoint_t *ep)
{ (void)ctx; (void)bufs; (void)sizes; (void)count; (void)ep; return -1; }

int wgc_test_dependency_smoke(void)
{
    closed = 0;
    if (sodium_init() < 0 || strcmp(sodium_version_string(), "1.0.23") != 0 ||
        strcmp(randombytes_implementation_name(), "sysrandom") != 0) return 1;
    unsigned char entropy[32];
    randombytes_buf(entropy, sizeof entropy);
    sodium_memzero(entropy, sizeof entropy);
    lwip_init();
    struct pbuf *packet = pbuf_alloc(PBUF_RAW, 32, PBUF_RAM);
    if (packet == NULL || pbuf_free(packet) != 1) return 2;
    if (wg_init() != WG_OK) return 3;
    wg_tun_ops_t tun = {
        .read = read_packet, .write = write_packet, .mtu = mtu,
        .name = name, .batch_size = batch, .close = close_adapter,
        .cancel = cancel_adapter, .ctx = &closed
    };
    wg_bind_ops_t bind = {
        .open = open_bind, .close = close_adapter, .send = send_packet,
        .recv = receive_packet, .batch_size = batch, .cancel = cancel_adapter, .ctx = &closed
    };
    wg_device_t *device = NULL;
    if (wg_device_new(&device, &tun, &bind, NULL) != WG_OK) { wg_cleanup(); return 4; }
    wg_device_close(device);
    wg_cleanup();
    return closed == 2 ? 0 : 5;
}
