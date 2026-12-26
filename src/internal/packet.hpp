#ifndef WGC_INTERNAL_PACKET_HPP
#define WGC_INTERNAL_PACKET_HPP
#include "types.hpp"
#include <memory>
#include <span>

namespace wgc {
// Owns bytes only, never a pbuf or vendor allocation. Pool/budget and maximum
// size are checked by copy before allocation. No queued borrowed spans.
class Packet {
public:
    Packet() noexcept;
    ~Packet();
    Packet(Packet&&) noexcept;
    Packet& operator=(Packet&&) noexcept;
    Packet(const Packet&) = delete;
    Packet& operator=(const Packet&) = delete;
    [[nodiscard]] static Status copy(std::span<const std::byte>,
                                     std::size_t maximum, Packet& out) noexcept;
    [[nodiscard]] std::span<const std::byte> bytes() const noexcept;
private:
    struct Storage;
    std::unique_ptr<Storage> storage_;
};
} // namespace wgc
#endif
