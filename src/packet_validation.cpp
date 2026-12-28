// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "packet_validation.hpp"
#include "internal/policy.hpp"
#include <algorithm>
#include <limits>

namespace wgc {
namespace {
unsigned byte(std::span<const std::byte> bytes, std::size_t index) noexcept {
    return std::to_integer<unsigned>(bytes[index]);
}
std::uint16_t word(std::span<const std::byte> bytes, std::size_t index) noexcept {
    return static_cast<std::uint16_t>((byte(bytes, index) << 8) | byte(bytes, index + 1));
}
bool same(const Address& left, const Address& right) noexcept {
    return left.family == right.family && left.octets == right.octets;
}
bool same(const Endpoint& left, const Endpoint& right) noexcept {
    return left.port == right.port && same(left.address, right.address);
}
void increment(std::uint64_t& value) noexcept {
    if (value != std::numeric_limits<std::uint64_t>::max()) ++value;
}
struct Envelope {
    Address source{}, destination{};
    unsigned protocol{};
    std::size_t length{};
    std::span<const std::byte> transport;
};
PacketDrop envelope(std::span<const std::byte> bytes, std::size_t mtu,
                    bool quotation, Envelope& out) noexcept {
    if (bytes.empty()) return PacketDrop::malformed;
    if (bytes.size() > mtu) return PacketDrop::too_large;
    const auto version = byte(bytes, 0) >> 4;
    std::size_t header{};
    if (version == 4) {
        if (bytes.size() < 20) return PacketDrop::malformed;
        header = (byte(bytes, 0) & 15) * 4;
        out.length = word(bytes, 2);
        if (header < 20 || header > bytes.size() || out.length < header)
            return PacketDrop::malformed;
        if (header != 20 || (word(bytes, 6) & 0xbfff) != 0)
            return PacketDrop::unsupported; // options, reserved bit, MF/offset
        out.protocol = byte(bytes, 9);
        std::copy_n(bytes.begin() + 12, 4, out.source.octets.begin());
        std::copy_n(bytes.begin() + 16, 4, out.destination.octets.begin());
    } else if (version == 6) {
        if (bytes.size() < 40) return PacketDrop::malformed;
        header = 40;
        out.length = header + word(bytes, 4);
        if (out.length == header) return PacketDrop::unsupported; // no jumbograms
        out.protocol = byte(bytes, 6);
        if (out.protocol != 6 && out.protocol != 17 && out.protocol != 58)
            return PacketDrop::unsupported; // no extension or fragment chains
        out.source.family = out.destination.family = AddressFamily::ipv6;
        std::copy_n(bytes.begin() + 8, 16, out.source.octets.begin());
        std::copy_n(bytes.begin() + 24, 16, out.destination.octets.begin());
    } else return PacketDrop::malformed;
    if (out.length > mtu) return PacketDrop::too_large;
    if (quotation ? bytes.size() > out.length : bytes.size() != out.length)
        return PacketDrop::malformed;
    out.transport = bytes.subspan(header);
    return PacketDrop::none;
}
PacketDrop transport(const Envelope& packet, bool quotation) noexcept {
    const auto bytes = packet.transport;
    if (bytes.size() < 8) return PacketDrop::malformed;
    if (packet.protocol != 6 && packet.protocol != 17) return PacketDrop::unsupported;
    if (word(bytes, 0) == 0 || word(bytes, 2) == 0) return PacketDrop::malformed;
    if (quotation) return PacketDrop::none; // compare the original validated signature
    if (packet.protocol == 17) {
        if (word(bytes, 4) != bytes.size()) return PacketDrop::malformed;
        if (packet.source.family == AddressFamily::ipv6 && word(bytes, 6) == 0)
            return PacketDrop::malformed;
        return PacketDrop::none;
    }
    if (bytes.size() < 20) return PacketDrop::malformed;
    const auto header = (byte(bytes, 12) >> 4) * 4;
    if (header < 20 || header > bytes.size()) return PacketDrop::malformed;
    const auto flags = byte(bytes, 13);
    if ((byte(bytes, 12) & 15) != 0 || (flags & 0x20) != 0)
        return PacketDrop::unsupported; // reserved/NS and urgent data unsupported
    if (((flags & 2) && (flags & 5)) || ((flags & 1) && (flags & 4)))
        return PacketDrop::malformed;
    if ((flags & 2) && bytes.size() != header) return PacketDrop::unsupported; // no TCP fast open
    for (std::size_t offset = 20; offset < header;) {
        const auto kind = byte(bytes, offset);
        if (kind == 0) break;
        if (kind == 1) { ++offset; continue; }
        if (offset + 2 > header) return PacketDrop::malformed;
        const auto length = byte(bytes, offset + 1);
        if (length < 2 || length > header - offset) return PacketDrop::malformed;
        offset += length;
    }
    return PacketDrop::none;
}
bool icmp_error(const Envelope& packet) noexcept {
    if (packet.transport.size() < 8) return false;
    const auto type = byte(packet.transport, 0), code = byte(packet.transport, 1);
    if (packet.source.family == AddressFamily::ipv4)
        return (type == 3 && code <= 15) || (type == 11 && code <= 1) || (type == 12 && code <= 2);
    return (type == 1 && code <= 6) || (type == 2 && code == 0) ||
        (type == 3 && code <= 1) || (type == 4 && code <= 2);
}
}

PacketPolicy::PacketPolicy(const ConfigView& config) noexcept : config_(config) {}

Status PacketPolicy::permit_flow(InnerProtocol protocol, Endpoint local, Endpoint remote, FlowId& out) noexcept {
    out = {};
    if ((protocol != InnerProtocol::tcp && protocol != InnerProtocol::udp) || local.port == 0 ||
        remote.port == 0 || local.address.family != remote.address.family) return Status::invalid_argument;
    if (check_local_source(local.address, config_) != Status::ok ||
        check_destination(remote.address, config_) != Status::ok) return Status::denied;
    if (find(protocol, local, remote, PacketDirection::transmit)) return Status::invalid_argument;
    if (next_id_ == 0) return Status::exhausted;
    for (auto& flow : flows_) {
        if (flow.id.value != 0) continue;
        flow = {};
        flow.local = local; flow.remote = remote; flow.protocol = protocol;
        flow.id.value = next_id_++;
        out = flow.id;
        return Status::ok;
    }
    return Status::exhausted;
}

Status PacketPolicy::retire_flow(FlowId id) noexcept {
    if (id.value == 0) return Status::closed;
    for (auto& flow : flows_) {
        if (flow.id.value != id.value) continue;
        flow = {};
        return Status::ok;
    }
    return Status::closed;
}

PacketPolicy::Flow* PacketPolicy::find(InnerProtocol protocol, const Endpoint& source,
                                      const Endpoint& destination, PacketDirection direction) noexcept {
    for (auto& flow : flows_) {
        if (flow.id.value == 0 || flow.protocol != protocol) continue;
        if (direction == PacketDirection::transmit ? same(flow.local, source) && same(flow.remote, destination) :
            same(flow.remote, source) && same(flow.local, destination)) return &flow;
    }
    return nullptr;
}

Status PacketPolicy::drop(PacketDirection direction, PacketDrop reason) noexcept {
    auto& drops = direction == PacketDirection::transmit ? counters_.transmit_drops : counters_.receive_drops;
    increment(drops[static_cast<std::size_t>(reason)]);
    if (reason == PacketDrop::malformed) return Status::invalid_argument;
    if (reason == PacketDrop::too_large) return Status::buffer_too_small;
    return Status::denied;
}

Status PacketPolicy::validate(PacketDirection direction, std::span<const std::byte> bytes, FlowId& out) noexcept {
    return check(direction, bytes, out, nullptr);
}
Status PacketPolicy::prepare_transmit(std::span<const std::byte> bytes, Transmission& ticket) noexcept {
    ticket = Transmission{};
    FlowId id;
    return check(PacketDirection::transmit, bytes, id, &ticket);
}
Status PacketPolicy::commit_transmit(Transmission& ticket) noexcept {
    if (ticket.policy_ != this) return Status::invalid_argument;
    ticket.policy_ = nullptr;
    for (auto& flow : flows_) if (flow.id.value != 0 && flow.id.value == ticket.id_.value) {
        if (ticket.signature_) flow.transmitted = {ticket.transport_, ticket.length_, true};
        increment(counters_.transmitted);
        return Status::ok;
    }
    return Status::denied;
}
Status PacketPolicy::check(PacketDirection direction, std::span<const std::byte> bytes, FlowId& out,
                          Transmission* ticket) noexcept {
    out = {};
    if (direction != PacketDirection::transmit && direction != PacketDirection::receive_authenticated)
        return Status::invalid_argument;
    Envelope packet;
    auto reason = envelope(bytes, config_.mtu, false, packet);
    if (reason != PacketDrop::none) return drop(direction, reason);
    const bool sending = direction == PacketDirection::transmit;
    if (check_local_source(sending ? packet.source : packet.destination, config_) != Status::ok ||
        check_destination(sending ? packet.destination : packet.source, config_) != Status::ok)
        return drop(direction, PacketDrop::address);
    const bool icmp = packet.source.family == AddressFamily::ipv4 ? packet.protocol == 1 : packet.protocol == 58;
    Flow* flow{};
    if (icmp) {
        if (packet.transport.size() < 8) return drop(direction, PacketDrop::malformed);
        if (!icmp_error(packet)) return drop(direction, PacketDrop::unsupported);
        Envelope quoted;
        reason = envelope(packet.transport.subspan(8), config_.mtu, true, quoted);
        if (reason != PacketDrop::none) return drop(direction, reason);
        reason = transport(quoted, true);
        if (reason != PacketDrop::none) return drop(direction, reason);
        if (quoted.source.family != packet.source.family) return drop(direction, PacketDrop::unrelated);
        const auto opposite = sending ? PacketDirection::receive_authenticated : PacketDirection::transmit;
        flow = find(static_cast<InnerProtocol>(quoted.protocol), {quoted.source, word(quoted.transport, 0)},
                    {quoted.destination, word(quoted.transport, 2)}, opposite);
        if (!flow) return drop(direction, PacketDrop::unrelated);
        const auto& original = sending ? flow->received : flow->transmitted;
        if (!original.valid || original.length != quoted.length ||
            !std::equal(original.transport.begin(), original.transport.end(), quoted.transport.begin()) ||
            (sending && !same(packet.destination, flow->remote.address)))
            return drop(direction, PacketDrop::unrelated);
    } else {
        reason = transport(packet, false);
        if (reason != PacketDrop::none) return drop(direction, reason);
        flow = find(static_cast<InnerProtocol>(packet.protocol), {packet.source, word(packet.transport, 0)},
                    {packet.destination, word(packet.transport, 2)}, direction);
        if (!flow) return drop(direction, PacketDrop::unsolicited);
        if (!sending && !flow->transmitted.valid) return drop(direction, PacketDrop::unsolicited);
        if (packet.protocol == 6) {
            const auto flags = byte(packet.transport, 13);
            if (sending && !flow->transmitted.valid && ((flags & 0x17) != 2))
                return drop(direction, PacketDrop::unsolicited);
            if (!sending && (((flags & 2) && !(flags & 0x10)) || !(flags & 0x14)))
                return drop(direction, PacketDrop::unsolicited);
        }
        if (ticket) {
            std::copy_n(packet.transport.begin(), 8, ticket->transport_.begin());
            ticket->length_ = packet.length; ticket->signature_ = true;
        } else {
            auto& signature = sending ? flow->transmitted : flow->received;
            std::copy_n(packet.transport.begin(), 8, signature.transport.begin());
            signature.length = packet.length;
            signature.valid = true;
        }
    }
    out = flow->id;
    if (ticket) { ticket->policy_ = this; ticket->id_ = flow->id; }
    else increment(sending ? counters_.transmitted : counters_.received);
    return Status::ok;
}
}
