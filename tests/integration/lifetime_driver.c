// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "lifetime_driver.h"
#include "vendor_prefix.h"
#include "device/wg_device.h"
#include "peer/wg_peer.h"
#include "lwip/priv/tcp_priv.h"
size_t lifetime_peer_size(void) { return sizeof(wg_peer_t); }
size_t lifetime_device_size(void) { return sizeof(wg_device_t); }
size_t lifetime_queue_size(void) { return sizeof(wg_queue_t); }
static wg_tun_ops_t saved, proxy;
static int read_held(void *context, uint8_t **buffers, int *sizes, int count, int offset) {
    (void)context;
    lifetime_before_tun_read();
    const int result = saved.read(saved.ctx, buffers, sizes, count, offset);
    lifetime_after_tun_read();
    return result;
}
const void *lifetime_proxy_tun(const void *value) {
    saved = *(const wg_tun_ops_t *)value; proxy = saved; proxy.read = read_held;
    return &proxy;
}
unsigned lifetime_pcb_count(void) {
    unsigned count = 0;
    for (struct tcp_pcb *p = tcp_active_pcbs; p; p = p->next) ++count;
    for (struct tcp_pcb *p = tcp_tw_pcbs; p; p = p->next) ++count;
    for (struct tcp_pcb *p = tcp_bound_pcbs; p; p = p->next) ++count;
    for (struct tcp_pcb_listen *p = tcp_listen_pcbs.listen_pcbs; p; p = p->next) ++count;
    return count;
}
int lifetime_seed_pcbs(void) {
    struct tcp_pcb *bound = tcp_new(), *listener = tcp_new(), *active = tcp_new(), *waiting = tcp_new();
    if (!bound || !listener || !active || !waiting) return -1;
    ip_addr_t address; IP_ADDR4(&address, 10, 77, 0, 2);
    if (tcp_bind(bound, &address, 41001) != ERR_OK || tcp_bind(listener, &address, 41002) != ERR_OK) return -1;
    if (!tcp_listen(listener)) return -1;
    ip_addr_t remote; IP_ADDR4(&remote, 10, 77, 0, 9);
    (void)tcp_connect(active, &remote, 443, NULL);
    waiting->state = TIME_WAIT;
    TCP_REG(&tcp_tw_pcbs, waiting);
    return lifetime_pcb_count() >= 4 ? 0 : -1;
}
