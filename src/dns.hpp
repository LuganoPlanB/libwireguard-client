// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_DNS_HPP
#define WGC_DNS_HPP
#include "internal/config.hpp"
#include <array>
#include <span>
#include <string_view>
namespace wgc {
class Tunnel;
namespace dns {
inline constexpr std::size_t maximum_answers = 16;
inline constexpr unsigned maximum_lookups = 32;
struct Question {
    std::array<char, 254> name{};
    std::size_t length{};
    AddressFamily family{};
    std::uint16_t transaction{};
};
// Numeric parsing never calls a system resolver. Invalid numeric-looking input
// is rejected rather than sent as a name.
[[nodiscard]] Status literal(std::string_view, Address&, bool& numeric) noexcept;
[[nodiscard]] Status question(std::string_view, AddressFamily, std::uint16_t,
                              Question&, std::span<std::byte>, std::size_t&) noexcept;
[[nodiscard]] Status response(const Question&, std::span<const std::byte>,
                              std::span<Address>, std::size_t&) noexcept;
[[nodiscard]] Status lookup(Tunnel&, const ConfigView&, std::string_view,
                            AddressFamily, Deadline, std::span<Address>, std::size_t&) noexcept;
}
}
#endif
