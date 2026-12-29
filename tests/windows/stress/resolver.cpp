// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later
// Reuse every parser/numeric helper from the real resolver. Only its lookup
// entry is redirected after public resolver admission, just as in the ELF test.
#include "dns.hpp"
#define lookup stress_real_lookup
#include "../../../src/resolver.cpp"
#undef lookup
extern "C" wgc::Status stress_lookup(wgc::Tunnel&, const wgc::ConfigView&, std::string_view,
    wgc::AddressFamily, wgc::Deadline, std::span<wgc::Address>, std::size_t&) noexcept;
namespace wgc::dns {
Status lookup(Tunnel& tunnel, const ConfigView& config, std::string_view name, AddressFamily family,
              Deadline deadline, std::span<Address> answers, std::size_t& count) noexcept {
    return stress_lookup(tunnel, config, name, family, deadline, answers, count);
}
}
