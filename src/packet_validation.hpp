#ifndef WGC_PACKET_VALIDATION_HPP
#define WGC_PACKET_VALIDATION_HPP
#include "internal/config.hpp"
#include <array>
#include <span>

namespace wgc {
enum class InnerProtocol : std::uint8_t { tcp = 6, udp = 17 };
enum class PacketDirection { transmit, receive_authenticated };
enum class PacketDrop : std::size_t {
    none, malformed, too_large, address, unsupported, unsolicited, unrelated, count
};
inline constexpr std::size_t packet_flow_capacity = 256;
struct PacketCounters {
    std::array<std::uint64_t, static_cast<std::size_t>(PacketDrop::count)> transmit_drops{};
    std::array<std::uint64_t, static_cast<std::size_t>(PacketDrop::count)> receive_drops{};
    std::uint64_t transmitted{}, received{};
};

// One stack owner serializes all operations, including validation after queued
// authenticated receive. No allocation, I/O, callbacks or retained packet spans.
// The immutable validated snapshot must outlive this noncopyable admission state.
// This is permission metadata, not a TCP stack, flow handle or transport API.
class PacketPolicy final {
public:
    explicit PacketPolicy(const ConfigView&) noexcept;
    PacketPolicy(const PacketPolicy&) = delete;
    PacketPolicy& operator=(const PacketPolicy&) = delete;
    [[nodiscard]] Status permit_flow(InnerProtocol, Endpoint local, Endpoint remote, FlowId& out) noexcept;
    [[nodiscard]] Status retire_flow(FlowId) noexcept;
    // Receive must already have engine authentication and AllowedIPs checks.
    // Success supplies the associated live flow. Failure clears it and records
    // one sanitized reason; callers drop rather than retrying on the host.
    [[nodiscard]] Status validate(PacketDirection, std::span<const std::byte>, FlowId& out) noexcept;
    [[nodiscard]] const PacketCounters& counters() const noexcept { return counters_; }
private:
    struct Signature {
        std::array<std::byte, 8> transport{};
        std::size_t length{};
        bool valid{};
    };
    struct Flow {
        Endpoint local{}, remote{};
        InnerProtocol protocol{};
        FlowId id{};
        Signature transmitted{}, received{};
    };
    ConfigView config_;
    std::array<Flow, packet_flow_capacity> flows_{};
    std::uint64_t next_id_{1};
    PacketCounters counters_{};
    [[nodiscard]] Flow* find(InnerProtocol, const Endpoint& source, const Endpoint& destination,
                            PacketDirection) noexcept;
    [[nodiscard]] Status drop(PacketDirection, PacketDrop) noexcept;
};
}
#endif
