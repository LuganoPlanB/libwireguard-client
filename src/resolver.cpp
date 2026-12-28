// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "dns.hpp"
#include "datagram.hpp"
#include "internal/tunnel.hpp"
#include "internal/policy.hpp"
#include "internal/runtime.hpp"
#include "vendor_prefix.h"
#include <sodium.h>
#include <algorithm>
#include <charconv>
#include <cstring>
#include <limits>

namespace wgc::dns {
namespace {
using Name = std::array<char, 254>;
unsigned byte(std::byte value) noexcept { return std::to_integer<unsigned>(value); }
unsigned word(std::span<const std::byte> bytes, std::size_t at) noexcept {
    return byte(bytes[at]) * 256 + byte(bytes[at + 1]);
}
void put(std::span<std::byte> bytes, std::size_t at, unsigned value) noexcept {
    bytes[at] = std::byte(value >> 8); bytes[at + 1] = std::byte(value & 255);
}
char lower(char c) noexcept { return c >= 'A' && c <= 'Z' ? static_cast<char>(c + ('a' - 'A')) : c; }
bool alnum(char c) noexcept { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'); }
bool normalize(std::string_view text, Name& result, std::size_t& size) noexcept {
    if (!text.empty() && text.back() == '.') text.remove_suffix(1);
    if (text.empty() || text.size() > 253) return false;
    std::size_t label{};
    for (std::size_t i = 0; i < text.size(); ++i) {
        const char c = lower(text[i]);
        if (c == '.') {
            if (!label || result[i - 1] == '-') return false;
            label = 0;
        } else {
            if ((!alnum(c) && c != '-') || (!label && c == '-') || ++label > 63) return false;
        }
        result[i] = c;
    }
    if (!label || result[text.size() - 1] == '-') return false;
    size = text.size(); return true;
}
// Compression pointers must point backward. Separate pointer and label budgets
// admit the full 253-byte name even through compression, while bounding cycles.
bool name(std::span<const std::byte> bytes, std::size_t& at, Name& out) noexcept {
    std::size_t cursor = at, size = 0;
    unsigned pointers = 0, labels = 0;
    bool jumped = false;
    for (;;) {
        if (cursor >= bytes.size()) return false;
        const auto length = byte(bytes[cursor++]);
        if ((length & 192) == 192) {
            if (++pointers > 128) return false;
            if (cursor >= bytes.size()) return false;
            const auto target = ((length & 63) << 8) | byte(bytes[cursor++]);
            if (target >= cursor - 2 || target < 12) return false;
            if (!jumped) at = cursor;
            jumped = true; cursor = target; continue;
        }
        if (length & 192) return false;
        if (!length) {
            if (!jumped) at = cursor;
            return true;
        }
        if (++labels > 127) return false;
        if (cursor + length > bytes.size() || size + length + (size ? 1 : 0) > 253) return false;
        if (size) out[size++] = '.';
        for (unsigned i = 0; i < length; ++i) {
            const char c = lower(static_cast<char>(byte(bytes[cursor++])));
            if ((!alnum(c) && c != '-') || ((!i || i + 1 == length) && c == '-')) return false;
            out[size++] = c;
        }
    }
}
bool same(const Address& a, const Address& b) noexcept { return a.family == b.family && a.octets == b.octets; }
}
Status literal(std::string_view text, Address& out, bool& numeric) noexcept {
    out = {}; numeric = text.find(':') != std::string_view::npos;
    if (!numeric) {
        numeric = !text.empty() && text.find_first_not_of("0123456789.") == std::string_view::npos;
        if (!numeric) return Status::ok;
        std::size_t at = 0;
        for (unsigned i = 0; i < 4; ++i) {
            auto end = text.find('.', at); if (end == std::string_view::npos) end = text.size();
            unsigned value{};
            const auto part = text.substr(at, end - at);
            const auto parsed = std::from_chars(part.data(), part.data() + part.size(), value);
            if (part.empty() || part.size() > 3 || (part.size() > 1 && part.front() == '0') ||
                parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size() || value > 255 ||
                (i < 3 ? end == text.size() : end != text.size())) return Status::invalid_argument;
            out.octets[i] = std::byte(value); at = end + 1;
        }
        return Status::ok;
    }
    out.family = AddressFamily::ipv6;
    std::array<unsigned, 8> groups{}; unsigned count = 0, gap = 9;
    std::size_t at = 0;
    if (text.starts_with("::")) { gap = 0; at = 2; }
    while (at < text.size()) {
        if (count == 8) return Status::invalid_argument;
        auto end = text.find(':', at); if (end == std::string_view::npos) end = text.size();
        const auto part = text.substr(at, end - at); unsigned value{};
        const auto parsed = std::from_chars(part.data(), part.data() + part.size(), value, 16);
        if (part.empty() || part.size() > 4 || parsed.ec != std::errc{} || parsed.ptr != part.data() + part.size()) return Status::invalid_argument;
        groups[count++] = value;
        if (end == text.size()) break;
        at = end + 1;
        if (at < text.size() && text[at] == ':') {
            if (gap != 9) return Status::invalid_argument;
            gap = count; ++at;
        } else if (at == text.size()) return Status::invalid_argument;
    }
    if ((gap == 9 && count != 8) || (gap != 9 && count >= 8) || text.empty()) return Status::invalid_argument;
    if (gap != 9) {
        const auto zeros = 8 - count;
        for (unsigned i = count; i > gap; --i) groups[i - 1 + zeros] = groups[i - 1];
        std::fill(groups.begin() + gap, groups.begin() + gap + zeros, 0);
    }
    for (unsigned i = 0; i < 8; ++i) { out.octets[i * 2] = std::byte(groups[i] >> 8); out.octets[i * 2 + 1] = std::byte(groups[i] & 255); }
    return Status::ok;
}
Status question(std::string_view text, AddressFamily family, std::uint16_t id,
                Question& q, std::span<std::byte> bytes, std::size_t& size) noexcept {
    size = 0; q = {};
    if (!normalize(text, q.name, q.length) || bytes.size() < q.length + 18) return Status::invalid_argument;
    q.family = family; q.transaction = id;
    std::fill(bytes.begin(), bytes.end(), std::byte{});
    put(bytes, 0, id); put(bytes, 2, 0x0100); put(bytes, 4, 1);
    std::size_t at = 12, begin = 0;
    for (std::size_t i = 0; i <= q.length; ++i) if (i == q.length || q.name[i] == '.') {
        bytes[at++] = std::byte(i - begin);
        for (; begin < i; ++begin) bytes[at++] = std::byte(static_cast<unsigned char>(q.name[begin]));
        begin = i + 1;
    }
    bytes[at++] = std::byte{}; put(bytes, at, family == AddressFamily::ipv4 ? 1 : 28); at += 2;
    put(bytes, at, 1); size = at + 2; return Status::ok;
}
Status response(const Question& q, std::span<const std::byte> bytes,
                std::span<Address> answers, std::size_t& count) noexcept {
    count = 0;
    if (bytes.size() < 12 || bytes.size() > 512 || word(bytes, 0) != q.transaction ||
        (word(bytes, 2) & 0xf870) != 0x8000 || word(bytes, 4) != 1) return Status::dns_failure;
    std::size_t at = 12; Name question_name{};
    if (!name(bytes, at, question_name) || question_name != q.name || at + 4 > bytes.size() ||
        word(bytes, at) != (q.family == AddressFamily::ipv4 ? 1U : 28U) || word(bytes, at + 2) != 1) return Status::dns_failure;
    at += 4;
    if (word(bytes, 2) & 0x0200) return Status::buffer_too_small;
    if (word(bytes, 2) & 15) return Status::dns_failure;
    struct Record { Name owner{}, alias{}; Address address{}; unsigned type{}; };
    std::array<Record, 32> records{};
    const unsigned answer_count = word(bytes, 6), total = answer_count + word(bytes, 8) + word(bytes, 10);
    if (total > records.size()) return Status::dns_failure;
    for (unsigned i = 0; i < total; ++i) {
        auto& r = records[i];
        if (!name(bytes, at, r.owner) || at + 10 > bytes.size()) return Status::dns_failure;
        const auto type = word(bytes, at), klass = word(bytes, at + 2), length = word(bytes, at + 8); at += 10;
        if (length > bytes.size() - at) return Status::dns_failure;
        const auto end = at + length;
        if (klass == 1 && (type == 1 || type == 28)) {
            if (length != (type == 1 ? 4U : 16U)) return Status::dns_failure;
            r.address.family = type == 1 ? AddressFamily::ipv4 : AddressFamily::ipv6;
            std::copy_n(bytes.begin() + at, length, r.address.octets.begin());
        } else if (type == 5) {
            if (klass != 1 || !name(bytes, at, r.alias) || at != end || r.alias[0] == 0) return Status::dns_failure;
        }
        if (i < answer_count && klass == 1) r.type = type;
        at = end;
    }
    if (at != bytes.size()) return Status::dns_failure;
    Name current = q.name; std::array<Name, 9> visited{};
    for (unsigned hop = 0; hop < visited.size(); ++hop) {
        if (std::find(visited.begin(), visited.begin() + hop, current) != visited.begin() + hop) return Status::dns_failure;
        visited[hop] = current;
        const Record* alias = nullptr;
        for (unsigned i = 0; i < answer_count; ++i) if (records[i].owner == current && records[i].type == 5) {
            if (alias && alias->alias != records[i].alias) return Status::dns_failure;
            alias = &records[i];
        }
        if (alias) {
            // CNAME and address data at one owner is contradictory.
            for (unsigned i = 0; i < answer_count; ++i) if (records[i].owner == current &&
                (records[i].type == 1 || records[i].type == 28)) return Status::dns_failure;
            current = alias->alias; continue;
        }
        std::array<Address, maximum_answers> found{}; std::size_t used = 0;
        for (unsigned i = 0; i < answer_count; ++i) {
            const auto& r = records[i];
            if (r.owner != current || r.type != (q.family == AddressFamily::ipv4 ? 1U : 28U)) continue;
            if (std::find_if(found.begin(), found.begin() + used, [&](const Address& a) { return same(a, r.address); }) != found.begin() + used) continue;
            if (used == found.size()) return Status::buffer_too_small;
            found[used++] = r.address;
        }
        if (!used) return Status::dns_failure;
        if (used > answers.size()) return Status::buffer_too_small;
        std::copy_n(found.begin(), used, answers.begin()); count = used; return Status::ok;
    }
    return Status::dns_failure;
}
Status lookup(Tunnel& tunnel, const ConfigView& config, std::string_view text, AddressFamily family,
              Deadline deadline, std::span<Address> answers, std::size_t& count) noexcept {
    count = 0;
    if (text.empty() || text.size() > 254 || answers.empty()) return Status::invalid_argument;
    if (std::none_of(config.local_addresses.begin(), config.local_addresses.end(),
                     [&](const Address& address) { return address.family == family; })) return Status::denied;
    Address numeric; bool is_numeric{};
    auto result = literal(text, numeric, is_numeric);
    if (result != Status::ok) return result;
    if (is_numeric) {
        if (numeric.family != family || check_destination(numeric, config) != Status::ok) return Status::denied;
        answers[0] = numeric; count = 1; return Status::ok;
    }
    Question q; std::array<std::byte, 512> bytes{}; std::size_t size{};
    std::uint16_t id{}; randombytes_buf(&id, sizeof(id));
    result = question(text, family, id, q, bytes, size);
    if (result != Status::ok) return result;
    if (config.dns_servers.size() != 1) return Status::dns_failure;
    const auto resolver = config.dns_servers.front();
    if (check_destination(resolver.address, config) != Status::ok) return Status::denied;
    std::shared_ptr<Datagram> flow;
    result = tunnel.open_datagram(resolver, flow, false);
    if (result == Status::contended) {
        // This is an internal mutex, distinct from real context exhaustion.
        // No flow or query has been published, so retrying cannot duplicate it.
        // Tunnel admission caps these temporary wait owners at 32 per generation.
        platform::Clock clock; platform::Event ready; platform::Cancellation token;
        for (auto status : {clock.initialize(), ready.initialize(), token.initialize()})
            if (status != Status::ok) return status;
        for (;;) {
            // Recheck parent cancellation/close at every admission attempt,
            // including before deciding that its deadline has expired.
            result = tunnel.open_datagram(resolver, flow, false);
            if (result != Status::contended) break;
            Deadline now;
            result = clock.now(now);
            if (result != Status::ok) return result;
            if (now.nanoseconds >= deadline.nanoseconds) return Status::timed_out;
            constexpr auto maximum = std::numeric_limits<std::uint64_t>::max();
            constexpr std::uint64_t interval = 1000000;
            const auto retry = now.nanoseconds > maximum - interval ? maximum : now.nanoseconds + interval;
            result = ready.wait({std::min(deadline.nanoseconds, retry)}, token);
            if (result != Status::ok && result != Status::timed_out) return result;
        }
    }
    if (result != Status::ok) return result;
    struct Cleanup { Tunnel& tunnel; std::shared_ptr<Datagram>& flow; ~Cleanup() { flow->abandon(); tunnel.end_call(); } } cleanup{tunnel, flow};
    result = flow->opened(deadline);
    if (result == Status::ok) result = flow->send(std::span<const std::byte>(bytes).first(size), deadline);
    if (result != Status::ok) return result;
    Endpoint sender;
    result = flow->receive(bytes, size, sender, deadline);
    if (result != Status::ok) return result;
    if (sender.port != resolver.port || !same(sender.address, resolver.address)) return Status::dns_failure;
    std::array<Address, maximum_answers> found{}; std::size_t used{};
    result = response(q, std::span<const std::byte>(bytes).first(size), found, used);
    if (result != Status::ok) return result;
    std::size_t permitted = 0;
    for (std::size_t i = 0; i < used; ++i) if (check_destination(found[i], config) == Status::ok) found[permitted++] = found[i];
    if (!permitted) return Status::denied;
    if (permitted > answers.size()) return Status::buffer_too_small;
    std::copy_n(found.begin(), permitted, answers.begin()); count = permitted; return Status::ok;
}
}
