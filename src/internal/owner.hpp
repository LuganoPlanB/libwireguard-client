#ifndef WGC_INTERNAL_OWNER_HPP
#define WGC_INTERNAL_OWNER_HPP
#include "config.hpp"
#include "packet.hpp"
#include <memory>
#include <span>
#include <string_view>

namespace wgc {
enum class FlowKind { stream, datagram };
struct OwnerCallbacks {
    // Only on stack-owner thread, including timers/queued work. Always consumes
    // packet. Tunnel's gate rejects late output with Status::closed without
    // entering Engine once shutdown begins; context lives through Owner::stop.
    Status (*transmit)(void* context, Packet packet) noexcept;
    void* context;
};
// Facade for bounded commands. lwIP objects exist only in its implementation
// and are touched only by its one worker, including pbuf freeing and timers.
class Owner {
public:
    Owner() noexcept;
    ~Owner();
    Owner(Owner&&) noexcept;
    Owner& operator=(Owner&&) noexcept;
    Owner(const Owner&) = delete;
    Owner& operator=(const Owner&) = delete;
    [[nodiscard]] Status start(const ConfigView&, OwnerCallbacks) noexcept;
    // Caller threads: copy borrowed input before returning, enqueue in order.
    // Dial and resolve apply policy before issuing any inner traffic.
    [[nodiscard]] Status dial(FlowKind, Endpoint, Deadline, FlowId& out) noexcept;
    [[nodiscard]] Status resolve(std::string_view name, AddressFamily,
                                 Deadline, FlowId& out) noexcept;
    [[nodiscard]] Status write(FlowId, std::span<const std::byte>) noexcept;
    // Copies available bytes, reports exact count; never retains output span.
    [[nodiscard]] Status read(FlowId, std::span<std::byte>, std::size_t& count) noexcept;
    [[nodiscard]] Status cancel(FlowId) noexcept;
    // Engine workers: consumes bytes into bounded ingress queue; no lwIP call.
    [[nodiscard]] Status receive(Packet packet) noexcept;
    // Control thread, after tunnel closes/drains transmit gate and engine joins.
    // Ingress/context stay alive through engine join. Drain/free on owner, join;
    // transmit attempts during cleanup still hit the closed tunnel gate.
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace wgc
#endif
