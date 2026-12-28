// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "api_operation.hpp"
namespace wgc::detail {
wgc_error error_name(wgc_error code, const char*& name) {
    switch (code) {
    case WGC_OK: name = "ok"; break;
    case WGC_INVALID: name = "invalid"; break;
    case WGC_BUSY: name = "busy"; break;
    case WGC_DENIED: name = "denied"; break;
    case WGC_UNSUPPORTED: name = "unsupported"; break;
    case WGC_TIMEOUT: name = "timeout"; break;
    case WGC_CANCELED: name = "canceled"; break;
    case WGC_CLOSED: name = "closed"; break;
    case WGC_RESET: name = "reset"; break;
    case WGC_DNS: name = "dns"; break;
    case WGC_TOO_LARGE: name = "too_large"; break;
    case WGC_RESOURCE: name = "resource"; break;
    case WGC_INTERNAL: name = "internal"; break;
    default: return WGC_INVALID;
    }
    return WGC_OK;
}
}
