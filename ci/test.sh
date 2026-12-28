#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

work=$1
mkdir -p "$work"
(
  cd tests/interop
  go mod download
  go mod verify
  go test -mod=readonly ./...
  go build -mod=readonly -o "$work/lab" .
)
suite() {
  local source=$1 build=$2
  shift 2
  cmake -S "$source" -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON "$@"
  cmake --build "$build" --parallel 4
  ctest --test-dir "$build" --output-on-failure --no-tests=error -j2
}
suite tests/preflight "$work/preflight"
suite . "$work/native" -DWGC_INPUT_DIR="$WGC_INPUT_DIR" \
  -DWGC_BUILD_TLS_EXAMPLE=ON -DWGC_INTEROP_LAB_BINARY="$work/lab" \
  -DWGC_EGRESS_LAB_INPUT_DIR:PATH= -DWGC_EGRESS_PROTECTED_BUNDLE:PATH=
suite cmake/probes "$work/probes" -DWGC_INPUT_DIR="$WGC_INPUT_DIR" \
  -DWGC_PROBE_DEVICE=ON -DWGC_SODIUM_PREFIX="$work/native/private-deps/sodium-install"
