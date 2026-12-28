// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#ifndef WGC_TEST_CONTRACT_CASES_HPP
#define WGC_TEST_CONTRACT_CASES_HPP
#include "internal/runtime.hpp"
#include <stdexcept>
#include <string_view>

namespace wgc::test {
inline void require(bool value, const char* message) {
    if (!value) throw std::runtime_error(message);
}
inline void expect(Status actual, Status expected, const char* message) {
    require(actual == expected, message);
}
inline Endpoint peer() {
    Endpoint result{};
    result.address.octets[0] = std::byte{127};
    result.address.octets[3] = std::byte{1};
    result.port = 51820;
    return result;
}
// Reusable against a native backend: no fake controls. UDP validation belongs
// to that backend's authorized native socket test lane.
[[nodiscard]] bool run_shared_case(std::string_view);
} // namespace wgc::test
#endif
