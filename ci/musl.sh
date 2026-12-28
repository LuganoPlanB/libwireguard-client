#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

target=$1
build=$2
sdk=$3
flags=
case "$target" in
  x86_64) cpu=x86_64; machine='Advanced Micro Devices X86-64' ;;
  arm_64) cpu=aarch64; machine=AArch64 ;;
  arm_hf) cpu=arm; flags=-march=armv7-a+fp; machine=ARM ;;
  riscv_64) cpu=riscv64; machine=RISC-V ;;
  *) exit 2 ;;
esac

cmake -S . -B "$build" -G Ninja -DCMAKE_BUILD_TYPE=Release \
  -DBUILD_TESTING=OFF -DWGC_MUSL=ON -DWGC_INPUT_DIR="$WGC_INPUT_DIR" \
  -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR="$cpu" \
  -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$flags" -DCMAKE_CXX_FLAGS="$flags" \
  -DCMAKE_EXE_LINKER_FLAGS=-static -DCMAKE_INSTALL_LIBDIR=lib \
  -DWGC_VERSION="${WGC_VERSION:-0.1.0}"
cmake --build "$build" --parallel 4
cmake --install "$build" --prefix "$sdk"
for name in portable-c17 portable-client; do
  exe="$sdk/bin/$name"
  readelf -h "$exe" | grep -E "Machine: +$machine$"
  info=$(readelf -l -d "$exe")
  if grep -Eq 'INTERP|NEEDED' <<<"$info"; then
    echo "$name has dynamic dependencies" >&2
    exit 1
  fi
done
(cd "$sdk" && sha256sum --quiet -c share/wireguard-client/SHA256SUMS)
