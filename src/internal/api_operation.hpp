#ifndef WGC_INTERNAL_API_OPERATION_HPP
#define WGC_INTERNAL_API_OPERATION_HPP
#include "wireguard_client.h"
namespace wgc::detail {
// Separately linked operation lets the C harness use the real API object with
// a private throwing double. Production has no selectable test hooks.
[[nodiscard]] wgc_error error_name(wgc_error code, const char*& name);
}
#endif
