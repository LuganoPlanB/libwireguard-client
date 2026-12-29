// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
#include "packets.hpp"
#include "config.hpp"
#include "config_fixture.h"
#include "internal/lwip_clock.hpp"
#include "../../owner/vendor_driver.h"
#include "vendor_prefix.h"
extern "C" {
#include <lwip/init.h>
#include <lwip/pbuf.h>
}
#include <array>
#include <atomic>
#include <barrier>
#include <cstdio>
#include <cstring>
#include <stdexcept>
#include <thread>

using namespace wgc;
namespace {
void require(bool condition, const char* message) { if (!condition) throw std::runtime_error(message); }
using Bytes = std::array<std::uint8_t, 28>;
Bytes packet(bool incoming) {
    Bytes bytes{}; bytes[0] = 0x45; bytes[3] = 28; bytes[8] = 64; bytes[9] = 17;
    bytes[12] = bytes[16] = 10; bytes[13] = bytes[17] = 77;
    bytes[15] = incoming ? 1 : 2; bytes[19] = incoming ? 2 : 1;
    bytes[20] = incoming ? 0 : 0x9c; bytes[21] = incoming ? 53 : 0x40;
    bytes[22] = incoming ? 0x9c : 0; bytes[23] = incoming ? 0x40 : 53; bytes[25] = 8;
    return bytes;
}
void run() {
    config_fixture input; config_fixture_init(&input);
    std::unique_ptr<ConfigSnapshot> snapshot;
    require(make_config_snapshot(&input.config, snapshot) == WGC_OK, "packet config");
    auto config = snapshot->view(); config.queue_packet_limit = 4; config.queue_byte_limit = 8192;
    PacketPolicy policy(config); FlowId flow;
    auto local = config.local_addresses[0], remote = local; remote.octets[3] = std::byte{1};
    require(policy.permit_flow(InnerProtocol::udp, {local, 40000}, {remote, 53}, flow) == Status::ok, "packet permission");
    require(lwip_clock_initialize() == Status::ok, "packet clock");
    struct StopClock { ~StopClock() { lwip_clock_stop(); } } stop_clock;
    lwip_init();
    Packets packets; require(packets.initialize(config, policy, {}) == Status::ok, "packet queues");
    require(owner_tun_metadata(packets.vendor_ops(), 1420) != 0, "memory TUN contract");
    const auto outbound = packet(false), inbound = packet(true);
    pbuf* first = pbuf_alloc(PBUF_RAW, 14, PBUF_RAM);
    pbuf* second = pbuf_alloc(PBUF_RAW, 14, PBUF_RAM);
    struct Chain { pbuf*& value; ~Chain() { if (value) pbuf_free(value); } } cleanup{first};
    Chain cleanup_second{second};
    require(first && second, "pbuf chain allocation");
    require(pbuf_take(first, outbound.data(), 14) == ERR_OK && pbuf_take(second, outbound.data() + 14, 14) == ERR_OK, "pbuf chain content");
    pbuf_cat(first, second); second = nullptr;
    require(packets.output(first) == Status::ok && first->ref == 1 && first->next->ref == 1, "borrowed pbuf ownership");
    std::memset(first->payload, 0xff, 14); std::memset(first->next->payload, 0xff, 14);
    require(pbuf_free(first) == 2, "caller releases both pbufs exactly once"); first = nullptr;
    std::array<std::uint8_t, 64> copied{}; copied.fill(0xa5);
    require(owner_tun_read(packets.vendor_ops(), copied.data(), static_cast<int>(copied.size()), 8) == 28 &&
        std::memcmp(copied.data() + 8, outbound.data(), 28) == 0 && copied[0] == 0xa5, "owned TX copy/headroom");
    for (unsigned index = 0; index < 4; ++index) {
        Packet value; require(Packet::copy(std::as_bytes(std::span(outbound)), 1420, value) == Status::ok &&
            packets.transmit(std::move(value)) == Status::ok, "bounded TX copy");
    }
    Packet refused; require(Packet::copy(std::as_bytes(std::span(outbound)), 1420, refused) == Status::ok &&
        packets.transmit(std::move(refused)) == Status::exhausted && packets.stats(true).packets == 4, "TX pressure bound");
    for (unsigned index = 0; index < 4; ++index)
        require(owner_tun_read(packets.vendor_ops(), copied.data(), static_cast<int>(copied.size()), 0) == 28, "TX drain");
    std::array<std::uint8_t*, 6> buffers{}; std::array<int, 6> sizes{}; auto rx = inbound;
    for (unsigned index = 0; index < buffers.size(); ++index) { buffers[index] = rx.data(); sizes[index] = 28; }
    require(owner_tun_batch(packets.vendor_ops(), buffers.data(), sizes.data(), 6, 0) == 4 &&
        packets.stats(false).packets == 4 && packets.stats(false).dropped == 2, "batch pressure consumes bounded prefix");
    rx.fill(0xff);
    std::array<std::byte, 28> result{}; std::size_t count{};
    require(packets.receive(result, count) == Status::ok && count == 28 &&
        std::memcmp(result.data(), inbound.data(), 28) == 0, "owned RX copy");
    result.fill(std::byte{0xa5});
    require(packets.receive(std::span(result).first(4), count) == Status::buffer_too_small && count == 28 &&
        result[0] == std::byte{0xa5} && result[27] == std::byte{0xa5}, "short receive consumes and preserves output");
    while (packets.receive(result, count) == Status::ok) {}
    std::barrier start(2); std::atomic<int> read_result{-99};
    std::thread waiting([&] { std::array<std::uint8_t, 64> bytes{}; start.arrive_and_wait();
        read_result = owner_tun_read(packets.vendor_ops(), bytes.data(), static_cast<int>(bytes.size()), 0);
    });
    struct Join { Packets& packets; std::thread& thread; ~Join() { packets.cancel(); if (thread.joinable()) thread.join(); } } join{packets, waiting};
    start.arrive_and_wait(); packets.cancel(); waiting.join();
    require(read_result == 0 && packets.stats(true).packets == 0 && packets.stats(false).packets == 0, "cancel drains both packet directions");
    owner_tun_cancel(packets.vendor_ops()); owner_tun_close(packets.vendor_ops());
    require(owner_tun_read(packets.vendor_ops(), copied.data(), static_cast<int>(copied.size()), 0) == 0, "sticky cancellation/repeated close");
    auto byte_config = config; byte_config.queue_packet_limit = 256; byte_config.queue_byte_limit = 1420;
    Packets byte_packets; require(byte_packets.initialize(byte_config, policy, {}) == Status::ok, "independent byte budget");
    std::array<std::byte, 1420> full{}; Packet full_packet;
    require(Packet::copy(full, full.size(), full_packet) == Status::ok && byte_packets.transmit(std::move(full_packet)) == Status::ok,
        "fill byte budget before packet budget");
    Packet extra; require(Packet::copy(std::as_bytes(std::span(outbound)), 1420, extra) == Status::ok &&
        byte_packets.transmit(std::move(extra)) == Status::exhausted && byte_packets.stats(true).packets == 1 &&
        byte_packets.stats(true).bytes == 1420, "byte pressure cannot exceed storage");
    byte_packets.cancel(); require(byte_packets.stats(true).bytes == 0, "cancel releases queued byte charge");
}
}
int main() {
    try { run(); std::puts("RESULT packets passed=1 failed=0 skipped=0"); return 0; }
    catch (const std::exception& error) { std::fprintf(stderr, "native packets: %s\n", error.what()); return 1; }
}
