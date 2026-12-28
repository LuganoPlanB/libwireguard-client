// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "dns.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
using namespace wgc;
namespace {
void require(bool value, const char* text) { if (!value) throw std::runtime_error(text); }
void put(std::vector<std::byte>& b, unsigned v) { b.push_back(std::byte(v >> 8)); b.push_back(std::byte(v & 255)); }
void address_record(std::vector<std::byte>& b) {
    put(b, 0xc00c); put(b, 1); put(b, 1); put(b, 0); put(b, 0); put(b, 4);
    for (unsigned v : {198, 18, 0, 9}) b.push_back(std::byte(v));
}
}
int main() {
    try {
        Address value; bool numeric;
        for (auto text : {"198.18.0.9", "fd77::1", "::", "2001:db8:0:1:2:3:4:5", "::1"})
            require(dns::literal(text, value, numeric) == Status::ok && numeric, "valid literal");
        for (auto text : {"198.018.0.9", "999.1.1.1", "1.1.1", "fd77:::1", "1::2::3", "fd77::1%1", ":::"})
            require(dns::literal(text, value, numeric) == Status::invalid_argument && numeric, "invalid literal");
        require(dns::literal("unique.example", value, numeric) == Status::ok && !numeric, "name classification");
        std::array<std::byte, 512> bytes{}; dns::Question q; std::size_t size{};
        for (const auto& text : std::vector<std::string>{"", ".", "a..b", "-a.example", "a-.example", "a_b.example", "a\x7f.example", std::string(64, 'a') + ".example", std::string(254, 'a')})
            require(dns::question(text, AddressFamily::ipv4, 17, q, bytes, size) == Status::invalid_argument && !size, "invalid DNS name");
        require(dns::question("UNIQUE.Example.", AddressFamily::ipv4, 17, q, bytes, size) == Status::ok, "query encoding");
        std::vector<std::byte> good(bytes.begin(), bytes.begin() + size);
        good[2] = std::byte{0x81}; good[3] = std::byte{0x80}; good[7] = std::byte{1}; address_record(good);
        std::array<Address, 16> answers{}; std::size_t count{};
        require(dns::response(q, good, answers, count) == Status::ok && count == 1 && answers[0].octets[3] == std::byte{9}, "compressed valid answer");
        for (unsigned labels : {126U, 127U}) {
            std::string maximum;
            for (unsigned i = 0; i < labels; ++i) { if (i) maximum += '.'; maximum += 'a'; }
            dns::Question longest; std::size_t length{};
            require(dns::question(maximum, AddressFamily::ipv4, 17, longest, bytes, length) == Status::ok, "maximum query name");
            std::vector<std::byte> wire(bytes.begin(), bytes.begin() + length);
            wire[2] = std::byte{0x81}; wire[3] = std::byte{0x80}; wire[7] = std::byte{1}; address_record(wire);
            require(wire.size() == maximum.size() + 34 && dns::response(longest, wire, answers, count) == Status::ok && count == 1,
                    "126/127 labels through compression including 253-byte name");
        }
        const auto baseline = answers;
        auto reject = [&](std::vector<std::byte> wire, const char* text, Status expected = Status::dns_failure) {
            count = 99;
            require(dns::response(q, wire, answers, count) == expected && !count && answers[0].octets == baseline[0].octets, text);
        };
        for (std::size_t length = 0; length < good.size(); ++length) reject({good.begin(), good.begin() + length}, "every truncated length");
        auto changed = good; changed[1] = std::byte{18}; reject(changed, "wrong transaction");
        changed = good; changed[13] = std::byte{'x'}; reject(changed, "wrong question");
        changed = good; changed[2] = std::byte{1}; reject(changed, "not a response");
        changed = good; changed[3] = std::byte{0x83}; reject(changed, "NXDOMAIN");
        changed = good; changed[2] = std::byte{0x83}; reject(changed, "truncation", Status::buffer_too_small);
        changed = good; changed.push_back(std::byte{}); reject(changed, "trailing bytes");
        changed = good; changed[size] = std::byte{0xc0}; changed[size + 1] = std::byte(size); reject(changed, "compression self cycle");
        changed = good; changed[size + 1] = std::byte{0xff}; reject(changed, "compression out of bounds");
        // A backward pointer can still loop through preceding labels. Both
        // expanded text and independent traversal budgets must stop it.
        changed = good; changed[size] = std::byte{1}; changed[size + 1] = std::byte{'a'};
        changed.insert(changed.begin() + size + 2, {std::byte{0xc0}, std::byte(size)});
        reject(changed, "backward label-pointer cycle");
        changed = good; changed[size + 11] = std::byte{3}; reject(changed, "A length mismatch");
        changed = good; changed[7] = std::byte{33}; reject(changed, "record bound");
        // A CNAME points back to its own question: valid wire, forbidden alias cycle.
        changed.assign(good.begin(), good.begin() + size); changed[7] = std::byte{1};
        put(changed, 0xc00c); put(changed, 5); put(changed, 1); put(changed, 0); put(changed, 0); put(changed, 2); put(changed, 0xc00c);
        reject(changed, "CNAME cycle");
        std::cout << "PASS bounded parser numeric names lengths source-question transaction aliases\n";
        return 0;
    } catch (const std::exception& e) { std::cerr << e.what() << '\n'; return 1; }
}
