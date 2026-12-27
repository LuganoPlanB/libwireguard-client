#include "wireguard_client.h"
#include "wireguard_client.h"
#include <string.h>
#include <limits.h>

_Static_assert(sizeof(wgc_error) == 4, "fixed error ABI");
_Static_assert(sizeof(wgc_address) == 20, "fixed address ABI");
_Static_assert(sizeof(wgc_endpoint) == 24, "fixed endpoint ABI");
_Static_assert(sizeof(wgc_prefix) == 24, "fixed prefix ABI");

int main(void) {
    const struct { wgc_error code; const char *name; } cases[] = {
        {0, "ok"}, {1, "invalid"}, {2, "busy"}, {3, "denied"},
        {4, "unsupported"}, {5, "timeout"}, {6, "canceled"}, {7, "closed"},
        {8, "reset"}, {9, "dns"}, {10, "too_large"}, {11, "resource"},
        {12, "internal"}
    };
    const wgc_error invalid[] = {-1, 13, INT32_MIN, INT32_MAX};
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        const char *name = NULL;
        if (wgc_error_name(cases[i].code, &name) != WGC_OK || name == NULL ||
            strcmp(name, cases[i].name) != 0) return 1;
        if (wgc_error_name(cases[i].code, NULL) != WGC_INVALID) return 2;
    }
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        const char *name = "must be cleared";
        if (wgc_error_name(invalid[i], &name) != WGC_INVALID || name != NULL) return 3;
    }
    {
        wgc_datagram *flow = NULL;
        wgc_error (*open_udp)(wgc_tunnel *, const wgc_endpoint *, wgc_datagram **) = wgc_udp_open;
        size_t count = 99;
        wgc_endpoint source, zero = {0};
        memset(&source, 0xa5, sizeof source);
        if (open_udp(NULL, NULL, &flow) != WGC_INVALID || flow != NULL) return 4;
        if (wgc_udp_send(NULL, NULL, 0, 0) != WGC_INVALID) return 5;
        if (wgc_udp_recv(NULL, NULL, 0, &count, &source, 0) != WGC_INVALID ||
            count != 0 || memcmp(&source, &zero, sizeof source) != 0) return 6;
        if (wgc_udp_cancel(NULL) != WGC_INVALID) return 7;
        wgc_udp_release(NULL);
    }
    return 0;
}
