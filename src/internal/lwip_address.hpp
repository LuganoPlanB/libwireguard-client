// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_PRIVATE_LWIP_ADDRESS_HPP
#define WGC_PRIVATE_LWIP_ADDRESS_HPP
#include "config.hpp"
#include "vendor_prefix.h"
extern "C" {
#include "lwip/ip_addr.h"
}
#include <cstring>

namespace wgc {
inline const Address* local_address(const ConfigView& config, AddressFamily family) noexcept {
    for (const auto& address : config.local_addresses)
        if (address.family == family) return &address;
    return nullptr;
}
inline ip_addr_t stack_address(const Address& address) noexcept {
    ip_addr_t result{};
    if (address.family == AddressFamily::ipv4) {
        IP_SET_TYPE_VAL(result, IPADDR_TYPE_V4);
        std::memcpy(&ip_2_ip4(&result)->addr, address.octets.data(), 4);
    } else {
        IP_SET_TYPE_VAL(result, IPADDR_TYPE_V6);
        std::memcpy(ip_2_ip6(&result)->addr, address.octets.data(), 16);
    }
    return result;
}
}
#endif
