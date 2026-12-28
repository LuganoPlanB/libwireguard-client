// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_INTERNAL_API_HANDLES_HPP
#define WGC_INTERNAL_API_HANDLES_HPP
#include "tunnel.hpp"
#include "../stream.hpp"
#include "../datagram.hpp"
#include <atomic>
#include <array>
struct wgc_tunnel {
    wgc::Tunnel tunnel;
    std::atomic<std::size_t> references{1};
};
inline void wgc_tunnel_drop(wgc_tunnel* value) noexcept {
    if (value && value->references.fetch_sub(1) == 1) delete value;
}
struct wgc_stream {
    std::shared_ptr<wgc::Stream> stream;
    wgc_tunnel* parent{};
    std::array<char, 255> requested_name{};
    std::size_t requested_name_size{};
    ~wgc_stream();
};
struct wgc_datagram {
    std::shared_ptr<wgc::Datagram> flow;
    wgc_tunnel* parent{};
    ~wgc_datagram();
};
#endif
