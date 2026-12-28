#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

set -euo pipefail

mkdir -p "$WGC_INPUT_DIR"
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
jq -r '.dependencies[] | [.name, .origin, .revision, .archive, .sha256] | @tsv' deps.lock |
while IFS=$'\t' read -r name origin revision archive digest; do
  file="$WGC_INPUT_DIR/$archive"
  if [[ $origin == *.git ]]; then
    git init --quiet "$scratch/$name"
    git -C "$scratch/$name" fetch --quiet --depth=1 "$origin" "$revision"
    git -C "$scratch/$name" -c tar.umask=0002 archive --format=tar \
      --prefix="$name/" "$revision" > "$file"
  else
    curl -fsSL --retry 3 --proto '=https' "$origin" -o "$file"
  fi
  echo "$digest  $file" | sha256sum -c -
done
