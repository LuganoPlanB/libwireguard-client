// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include <stdint.h>
#include <stddef.h>
struct packing_before { char tag; uint64_t value; };
#include <lwip/prot/ip4.h>
#include <lwip/prot/ip6.h>
#include <lwip/prot/tcp.h>
#include <lwip/prot/udp.h>
#include <lwip/prot/icmp.h>
#include <lwip/prot/icmp6.h>
struct packing_after { char tag; uint64_t value; };
#define WIRE(type, size) _Static_assert(sizeof(struct type) == (size) && _Alignof(struct type) == 1, #type " wire layout")
WIRE(ip_hdr, 20);
WIRE(ip6_hdr, 40);
WIRE(tcp_hdr, 20);
WIRE(udp_hdr, 8);
WIRE(icmp_echo_hdr, 8);
WIRE(icmp6_hdr, 8);
_Static_assert(offsetof(struct ip_hdr, src) == 12 && offsetof(struct ip_hdr, dest) == 16, "IPv4 addresses");
_Static_assert(offsetof(struct ip6_hdr, src) == 8 && offsetof(struct ip6_hdr, dest) == 24, "IPv6 addresses");
_Static_assert(offsetof(struct tcp_hdr, seqno) == 4 && offsetof(struct tcp_hdr, ackno) == 8, "TCP sequence fields");
_Static_assert(offsetof(struct udp_hdr, len) == 4 && offsetof(struct udp_hdr, chksum) == 6, "UDP fields");
_Static_assert(sizeof(struct packing_before) == 16 && offsetof(struct packing_before, value) == 8, "native packing before");
_Static_assert(sizeof(struct packing_after) == sizeof(struct packing_before) &&
               offsetof(struct packing_after, value) == offsetof(struct packing_before, value), "wire headers restore packing");
#pragma pack(push, 2)
PACK_STRUCT_BEGIN
struct scoped_wire { uint8_t tag; uint32_t value; } PACK_STRUCT_STRUCT;
PACK_STRUCT_END
#pragma warning(push)
#pragma warning(disable: 4121) /* This one canary deliberately exercises pack(2). */
struct packing_two { uint8_t tag; uint32_t value; };
#pragma warning(pop)
_Static_assert(sizeof(struct scoped_wire) == 5 && offsetof(struct scoped_wire, value) == 1, "scoped wire packing");
_Static_assert(sizeof(struct packing_two) == 6 && offsetof(struct packing_two, value) == 2, "nested packing restored");
#pragma pack(pop)
struct packing_final { char tag; uint64_t value; };
_Static_assert(sizeof(struct packing_final) == 16 && offsetof(struct packing_final, value) == 8, "native packing restored");
int probe_layout(void) { return 0; }
