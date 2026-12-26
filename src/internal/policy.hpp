#ifndef WGC_INTERNAL_POLICY_HPP
#define WGC_INTERNAL_POLICY_HPP
#include "types.hpp"
#include <span>

namespace wgc {
// Pure value checks, on any caller thread. Omitted families, empty sets and
// excluded destinations are denied; no result requests direct host access.
[[nodiscard]] Status check_destination(const Address&, std::span<const Prefix>) noexcept;
[[nodiscard]] Status check_inner_source(const Address&, std::span<const Prefix>) noexcept;
} // namespace wgc
#endif
