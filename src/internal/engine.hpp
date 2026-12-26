#ifndef WGC_INTERNAL_ENGINE_HPP
#define WGC_INTERNAL_ENGINE_HPP
#include "config.hpp"
#include "packet.hpp"
#include <memory>

namespace wgc {
struct EngineCallbacks {
    // Engine workers transfer authenticated inner bytes into a bounded queue.
    // Always consumes packet, even on failure. Never calls lwIP or app code.
    Status (*received)(void* context, Packet packet) noexcept;
    void* context;
};
class Engine {
public:
    Engine() noexcept;
    ~Engine(); // control thread only; calls stop before releasing adapter state
    Engine(Engine&&) noexcept;
    Engine& operator=(Engine&&) noexcept;
    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;
    // Control thread; preopens immutable-peer transport before engine up.
    // Copies config and callbacks; failure leaves a stopped, reusable object.
    [[nodiscard]] Status start(const ConfigView&, EngineCallbacks) noexcept;
    // Single stack-owner thread through tunnel's transmit gate only; transfers
    // bytes to bounded engine queue. No submit may overlap start or stop.
    [[nodiscard]] Status submit(Packet packet) noexcept;
    // Control thread only, never from callbacks. Tunnel first closes transmit
    // admission and waits for in-flight submit calls; late owner callbacks are
    // rejected at that gate without entering Engine. Then wake, join, close.
    // Returns only after no callback can run; idempotent on a stopped object.
    void stop() noexcept;
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};
} // namespace wgc
#endif
