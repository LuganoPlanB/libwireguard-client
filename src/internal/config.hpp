#ifndef WGC_INTERNAL_CONFIG_HPP
#define WGC_INTERNAL_CONFIG_HPP
#include "types.hpp"
#include <array>
#include <span>

namespace wgc {
// Call-duration view only. Validation and open must copy into bounded owned
// storage before returning; asynchronous work must never retain these spans.
struct ConfigView {
    Endpoint peer{};
    std::array<std::byte, 32> private_key{};
    std::array<std::byte, 32> peer_key{};
    std::span<const Prefix> allowed;
    std::span<const Address> local_addresses;
    std::span<const Endpoint> dns_servers;
    std::size_t queue_packet_limit{};
    std::size_t queue_byte_limit{};
};
[[nodiscard]] Status validate_config(const ConfigView&) noexcept;
} // namespace wgc
#endif
