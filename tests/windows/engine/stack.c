// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <sodium.h>
#include <lwip/init.h>
#include <lwip/pbuf.h>
#include <lwip/timeouts.h>
#include <stdio.h>
#include <string.h>
#if !NO_SYS || !LWIP_TCP || !LWIP_UDP || !LWIP_IPV4 || !LWIP_IPV6 || LWIP_SOCKET || LWIP_NETCONN || \
    LWIP_ARP || LWIP_ETHERNET || LWIP_DNS || LWIP_DHCP || LWIP_AUTOIP || LWIP_IGMP || LWIP_RAW || \
    LWIP_SNMP || LWIP_MDNS_RESPONDER || IP_FRAG || IP_REASSEMBLY || IP_FORWARD || \
    LWIP_IPV6_AUTOCONFIG || LWIP_IPV6_SEND_ROUTER_SOLICIT || LWIP_IPV6_DUP_DETECT_ATTEMPTS || \
    LWIP_IPV6_MLD || LWIP_IPV6_DHCP6 || LWIP_IPV6_FORWARD || LWIP_IPV6_FRAG || LWIP_IPV6_REASS
#error Unapproved lwIP module enabled
#endif
/* Test-only clock. The production Windows runtime is a separate milestone. */
u32_t sys_now(void) { return (u32_t)GetTickCount64(); }
static int fired;
static void timer(void *ctx) { ++*(int *)ctx; }
int probe_layout(void);
int main(void)
{
    if (probe_layout() != 0) return 5;
    if (sodium_init() < 0 || strcmp(sodium_version_string(), "1.0.23") != 0 ||
        strcmp(randombytes_implementation_name(), "sysrandom") != 0) return 1;
    unsigned char entropy[32];
    randombytes_buf(entropy, sizeof entropy);
    sodium_memzero(entropy, sizeof entropy);
    lwip_init();
    const unsigned char expected[] = {1, 2, 3, 4};
    unsigned char actual[sizeof expected] = {0};
    struct pbuf *packet = pbuf_alloc(PBUF_RAW, (u16_t)sizeof expected, PBUF_RAM);
    if (!packet) return 2;
    int result = pbuf_take(packet, expected, (u16_t)sizeof expected) != ERR_OK ||
        pbuf_copy_partial(packet, actual, (u16_t)sizeof actual, 0) != sizeof actual ||
        memcmp(expected, actual, sizeof expected) != 0;
    if (pbuf_free(packet) != 1 || result) return 3;
    sys_timeout(0, timer, &fired);
    sys_check_timeouts();
    if (fired != 1) return 4;
    puts("lwIP: locked raw IPv4/IPv6 options, pbuf roundtrip, timer and sodium sysrandom passed");
    return 0;
}
