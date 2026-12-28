// SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
// SPDX-License-Identifier: GPL-3.0-or-later

#include "vendor_driver.h"
#include "wireguard.h"
#include <string.h>
int owner_tun_read(const void *ops, uint8_t *buffer, int capacity, int offset) {
    const wg_tun_ops_t *tun = ops;
    uint8_t *buffers[] = {buffer}; int sizes[] = {capacity};
    const int result = tun->read(tun->ctx, buffers, sizes, 1, offset);
    return result == 1 ? sizes[0] : result;
}
int owner_tun_write(const void *ops, uint8_t *buffer, int size, int offset) {
    uint8_t *buffers[] = {buffer}; int sizes[] = {size};
    return owner_tun_batch(ops, buffers, sizes, 1, offset);
}
int owner_tun_batch(const void *ops, uint8_t **buffers, const int *sizes, int count, int offset) {
    const wg_tun_ops_t *tun = ops;
    return tun->write(tun->ctx, buffers, sizes, count, offset);
}
void owner_tun_cancel(const void *ops) { const wg_tun_ops_t *tun = ops; tun->cancel(tun->ctx); }
void owner_tun_close(const void *ops) { const wg_tun_ops_t *tun = ops; tun->close(tun->ctx); }
int owner_tun_metadata(const void *ops, int mtu) {
    const wg_tun_ops_t *tun = ops;
    return tun->mtu(tun->ctx) == mtu && tun->batch_size(tun->ctx) == 1 &&
        tun->events(tun->ctx) == 0 && strcmp(tun->name(tun->ctx), "wgc-inner") == 0;
}
