#ifndef WGC_PRIVATE_LWIPOPTS_H
#define WGC_PRIVATE_LWIPOPTS_H
#define NO_SYS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_IPV4 1
#define LWIP_IPV6 0
#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_TCP 1
#define LWIP_UDP 1
#define MEMP_NUM_UDP_PCB 32
#define LWIP_RAW 0
#define LWIP_DNS 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_IGMP 0
#define LWIP_SNMP 0
#define LWIP_MDNS_RESPONDER 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_HAVE_LOOPIF 0
#define IP_FORWARD 0
#define IP_FRAG 0
#define IP_REASSEMBLY 0
#define MEM_ALIGNMENT 8
#define MEM_SIZE (64 * 1024)
#define TCP_MSS 1360
#define MEMP_NUM_TCP_SEG 48
#define MEMP_NUM_TCP_PCB 32
#define MEMP_NUM_SYS_TIMEOUT 64
#define LWIP_SUPPORT_CUSTOM_PBUF 1
#define TCP_WND (8 * TCP_MSS)
#define TCP_SND_BUF (8 * TCP_MSS)
/* Conservative functional profile: drop out-of-order data and rely on TCP
 * retransmission. Separate advisory qualification/release gates remain open. */
#define TCP_QUEUE_OOSEQ 0
#define LWIP_STATS 0
#define LWIP_DONT_PROVIDE_BYTEORDER_FUNCTIONS 1
#endif
