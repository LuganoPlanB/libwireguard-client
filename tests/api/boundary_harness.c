// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "wireguard_client.h"
#include "boundary_control.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "boundary check failed line %d\n", __LINE__); return 1; \
} } while (0)
int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned executed = 0;
    if (strcmp(argv[1], "guard") == 0) {
        const int result = boundary_network_control();
        if (!result) puts("RESULT boundary case=guard executed=1 passed=1 failed=0 skipped=0");
        return result;
    }
    if (strcmp(argv[1], "entry") == 0) {
        /* Three acquisitions, plus a throw after moving the first owner. */
        for (int kind = 1; kind <= 4; ++kind) {
            for (int step = 0; step <= 3; ++step) {
                const char *name = "must be cleared";
                boundary_inject(kind, step);
                wgc_error expected = kind == 1 ? WGC_RESOURCE :
                                     kind == 4 ? WGC_DENIED : WGC_INTERNAL;
                CHECK(wgc_error_name(WGC_OK, &name) == expected);
                CHECK(name == NULL);
                CHECK(boundary_acquired() == step);
                CHECK(boundary_destroyed() == step && boundary_live() == 0);
                ++executed;
            }
        }
        boundary_inject(0, -1);
        {
            const char *name = NULL;
            CHECK(wgc_error_name(WGC_OK, &name) == WGC_OK);
            CHECK(name != NULL && strcmp(name, "double-ok") == 0);
            CHECK(boundary_acquired() == 3 && boundary_destroyed() == 3);
            CHECK(boundary_live() == 0);
            ++executed;
        }
        boundary_inject(1, 0);
        CHECK(wgc_error_name(WGC_OK, NULL) == WGC_INVALID);
        CHECK(boundary_acquired() == 0 && boundary_live() == 0);
        ++executed;
    } else {
        int worker = strcmp(argv[1], "worker") == 0;
        CHECK(worker || strcmp(argv[1], "callback") == 0);
        for (int kind = 0; kind <= 3; ++kind)
            for (int step = 0; step <= 3; ++step) {
                CHECK(boundary_callback_worker(kind, step, worker) == 0);
                ++executed;
            }
        /* Fail while a callback/worker is held, before the normal release. */
        CHECK(boundary_callback_worker(4, 3, worker) == WGC_INTERNAL);
        CHECK(boundary_probe_flags() == BOUNDARY_PROBE_ALL);
        CHECK(boundary_acquired() == 3 && boundary_destroyed() == 3);
        CHECK(boundary_live() == 0 && boundary_contexts() == 0);
        CHECK(boundary_lifetime_failures() == 0);
        ++executed;
        /* Missing setup or held-work preconditions cannot mimic that probe. */
        for (int setup = 5; setup <= 6; ++setup) {
            CHECK(boundary_callback_worker(setup, 3, worker) == WGC_INVALID);
            CHECK(boundary_probe_flags() == 0);
            CHECK(boundary_acquired() == 0 && boundary_destroyed() == 0);
            CHECK(boundary_live() == 0 && boundary_contexts() == 0);
            CHECK(boundary_lifetime_failures() == 0);
            ++executed;
        }
    }
    CHECK(boundary_network_attempts() == 0);
    printf("RESULT boundary case=%s executed=%u passed=%u failed=0 skipped=0\n", argv[1], executed, executed);
    return 0;
}
