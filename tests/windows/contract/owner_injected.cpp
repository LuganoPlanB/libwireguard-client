// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Only this test consumer recompiles the production owner with observed lwIP
// call boundaries. The production SDK archive is never rewritten or replaced.
#include "vendor_prefix.h"
extern "C" {
#include <lwip/init.h>
#include <lwip/ip.h>
#include <lwip/ip4.h>
#include <lwip/ip6.h>
#include <lwip/netif.h>
#include <lwip/pbuf.h>
#include <lwip/priv/tcp_priv.h>
#include <lwip/timeouts.h>
}
extern "C" decltype(lwip_init) __wrap_wgc_private_lwip_init;
extern "C" decltype(sys_restart_timeouts) __wrap_wgc_private_sys_restart_timeouts;
extern "C" decltype(sys_check_timeouts) __wrap_wgc_private_sys_check_timeouts;
extern "C" decltype(sys_timeouts_sleeptime) __wrap_wgc_private_sys_timeouts_sleeptime;
extern "C" decltype(sys_timeout) __wrap_wgc_private_sys_timeout;
extern "C" decltype(sys_untimeout) __wrap_wgc_private_sys_untimeout;
extern "C" decltype(netif_add) __wrap_wgc_private_netif_add;
extern "C" decltype(netif_set_default) __wrap_wgc_private_netif_set_default;
extern "C" decltype(netif_set_up) __wrap_wgc_private_netif_set_up;
extern "C" decltype(netif_set_down) __wrap_wgc_private_netif_set_down;
extern "C" decltype(netif_set_link_up) __wrap_wgc_private_netif_set_link_up;
extern "C" decltype(netif_set_link_down) __wrap_wgc_private_netif_set_link_down;
extern "C" decltype(netif_remove) __wrap_wgc_private_netif_remove;
extern "C" decltype(ip4_route) __wrap_wgc_private_ip4_route;
extern "C" decltype(ip4_output_if) __wrap_wgc_private_ip4_output_if;
extern "C" decltype(pbuf_alloc) __wrap_wgc_private_pbuf_alloc;
extern "C" decltype(pbuf_take) __wrap_wgc_private_pbuf_take;
extern "C" decltype(pbuf_copy_partial) __wrap_wgc_private_pbuf_copy_partial;
extern "C" decltype(pbuf_free) __wrap_wgc_private_pbuf_free;
extern "C" decltype(ip_input) __wrap_wgc_private_ip_input;
// Windows vendor_prefix.h is deliberately empty: namespace rewriting follows
// compilation. ELF builds already map upstream labels in that generated file.
#if !defined(lwip_init)
#define lwip_init __wrap_wgc_private_lwip_init
#define sys_restart_timeouts __wrap_wgc_private_sys_restart_timeouts
#define sys_check_timeouts __wrap_wgc_private_sys_check_timeouts
#define sys_timeouts_sleeptime __wrap_wgc_private_sys_timeouts_sleeptime
#define sys_timeout __wrap_wgc_private_sys_timeout
#define sys_untimeout __wrap_wgc_private_sys_untimeout
#define netif_add __wrap_wgc_private_netif_add
#define netif_set_default __wrap_wgc_private_netif_set_default
#define netif_set_up __wrap_wgc_private_netif_set_up
#define netif_set_down __wrap_wgc_private_netif_set_down
#define netif_set_link_up __wrap_wgc_private_netif_set_link_up
#define netif_set_link_down __wrap_wgc_private_netif_set_link_down
#define netif_remove __wrap_wgc_private_netif_remove
#define ip4_route __wrap_wgc_private_ip4_route
#define ip4_output_if __wrap_wgc_private_ip4_output_if
#define pbuf_alloc __wrap_wgc_private_pbuf_alloc
#define pbuf_take __wrap_wgc_private_pbuf_take
#define pbuf_copy_partial __wrap_wgc_private_pbuf_copy_partial
#define pbuf_free __wrap_wgc_private_pbuf_free
#define ip_input __wrap_wgc_private_ip_input
#else
#define wgc_private_lwip_init __wrap_wgc_private_lwip_init
#define wgc_private_sys_restart_timeouts __wrap_wgc_private_sys_restart_timeouts
#define wgc_private_sys_check_timeouts __wrap_wgc_private_sys_check_timeouts
#define wgc_private_sys_timeouts_sleeptime __wrap_wgc_private_sys_timeouts_sleeptime
#define wgc_private_sys_timeout __wrap_wgc_private_sys_timeout
#define wgc_private_sys_untimeout __wrap_wgc_private_sys_untimeout
#define wgc_private_netif_add __wrap_wgc_private_netif_add
#define wgc_private_netif_set_default __wrap_wgc_private_netif_set_default
#define wgc_private_netif_set_up __wrap_wgc_private_netif_set_up
#define wgc_private_netif_set_down __wrap_wgc_private_netif_set_down
#define wgc_private_netif_set_link_up __wrap_wgc_private_netif_set_link_up
#define wgc_private_netif_set_link_down __wrap_wgc_private_netif_set_link_down
#define wgc_private_netif_remove __wrap_wgc_private_netif_remove
#define wgc_private_ip4_route __wrap_wgc_private_ip4_route
#define wgc_private_ip4_output_if __wrap_wgc_private_ip4_output_if
#define wgc_private_pbuf_alloc __wrap_wgc_private_pbuf_alloc
#define wgc_private_pbuf_take __wrap_wgc_private_pbuf_take
#define wgc_private_pbuf_copy_partial __wrap_wgc_private_pbuf_copy_partial
#define wgc_private_pbuf_free __wrap_wgc_private_pbuf_free
#define wgc_private_ip_input __wrap_wgc_private_ip_input
#endif
#include "../../../src/owner.cpp"
