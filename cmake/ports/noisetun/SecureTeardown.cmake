# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

# Narrow lifetime-only correction to the exact locked source. Input archives
# remain unchanged. Reject upgrades or source edits before applying any patch.
foreach(pair IN ITEMS
    "src/peer/wg_peer.c|dc2f948fd551cf1b2b6315657c3866d9c31e548aca538416a5705e796383050b|free(peer)|wg_secure_zero(peer, sizeof(*peer))"
    "src/device/wg_device.c|e95710c2c2ba64e5c230e90356d8c428e54e53b5dd04e7018d3dd46f0bb02bf3|wg_aligned_free(dev)|wg_secure_zero(dev, sizeof(*dev))")
  string(REPLACE "|" ";" fields "${pair}")
  list(GET fields 0 relative)
  list(GET fields 1 expected)
  list(GET fields 2 release)
  list(GET fields 3 wipe)
  # CMake list delimiters consume the C semicolon; restore it explicitly.
  string(APPEND release ";")
  string(APPEND wipe ";")
  set(path "${WGC_PATCH_NOISETUN}/${relative}")
  file(SHA256 "${path}" actual)
  if(NOT actual STREQUAL expected)
    message(FATAL_ERROR "Secure teardown patch input mismatch: ${relative}")
  endif()
  file(READ "${path}" source)
  string(REPLACE "${release}" "${wipe}\n    ${release}" patched "${source}")
  if(source STREQUAL patched)
    message(FATAL_ERROR "Secure teardown patch release site missing: ${relative}")
  endif()
  file(WRITE "${path}" "${patched}")
endforeach()
