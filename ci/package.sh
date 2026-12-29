#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

artifacts=$1
dist=$2
name="libwireguard-client-$WGC_VERSION-linux"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
root="$stage/$name"
candidate=$(git rev-parse --verify "${WGC_CANDIDATE:-HEAD}^{commit}")
mkdir -p "$root/source/inputs" "$dist"
git archive "$candidate" | tar -xf - -C "$root/source"
cp "$root/source/"{README.md,AGENTS.md,LICENSE} "$root"
cp -r "$root/source/docs" "$root/"
cp "$artifacts/inputs/"*.tar* "$root/source/inputs/"
cmake -DWGC_INPUT_DIR="$root/source/inputs" -P cmake/probes/VerifyInputs.cmake
printf 'Source: %s\nDyne musl: %s\n' "$candidate" "$MUSL_VERSION" > "$root/build.txt"
for arch in x86_64 arm_64 arm_hf riscv_64; do
  tar -C "$root" -xf "$artifacts/sdk-$arch/$arch.tar" "$arch"
  (
    cd "$root/$arch"
    test -s lib/libwireguard-client.a
    test -s include/wireguard_client.h
    test -x bin/portable-client
    test -x bin/portable-c17
    data=share/wireguard-client
    grep -Fq "SDK version: $WGC_VERSION (" "$data/build-info.txt"
    cmp "$root/LICENSE" "$data/LICENSE"
    sha256sum --quiet -c "$data/SHA256SUMS"
  )
done
(cd "$root" && find . -type f ! -path ./SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS)
tar -C "$stage" -cJf "$dist/$name.tar.xz" "$name"
