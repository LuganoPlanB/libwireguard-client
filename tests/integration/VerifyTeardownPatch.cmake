# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

file(READ "${ROOT}/deps.lock" lock)
string(JSON archive GET "${lock}" dependencies 0 archive)
string(RANDOM LENGTH 16 ALPHABET abcdef0123456789 nonce)
set(directory "${BINARY}/patch-${nonce}")
file(MAKE_DIRECTORY "${directory}")
file(ARCHIVE_EXTRACT INPUT "${INPUTS}/${archive}" DESTINATION "${directory}"
  PATTERNS noisetun/src/peer/wg_peer.c noisetun/src/device/wg_device.c)
set(patch "${ROOT}/cmake/ports/noisetun/SecureTeardown.cmake")
execute_process(COMMAND "${CMAKE_COMMAND}" "-DWGC_PATCH_NOISETUN=${directory}/noisetun" -P "${patch}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Secure teardown clean input failed: ${errors}")
endif()
foreach(pair IN ITEMS "peer/wg_peer.c|peer" "device/wg_device.c|dev")
  string(REPLACE "|" ";" fields "${pair}")
  list(GET fields 0 relative)
  list(GET fields 1 variable)
  file(READ "${directory}/noisetun/src/${relative}" patched)
  string(REGEX MATCHALL "wg_secure_zero\\(${variable}, sizeof\\(\\*${variable}\\)\\)" sites "${patched}")
  list(LENGTH sites count)
  if(NOT count EQUAL 2)
    message(FATAL_ERROR "Expected normal and partial release wipes: ${relative}")
  endif()
endforeach()
file(APPEND "${directory}/noisetun/src/peer/wg_peer.c" "\n/* changed input */\n")
execute_process(COMMAND "${CMAKE_COMMAND}" "-DWGC_PATCH_NOISETUN=${directory}/noisetun" -P "${patch}"
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE errors)
if(result EQUAL 0 OR NOT errors MATCHES "Secure teardown patch input mismatch")
  message(FATAL_ERROR "Secure teardown accepted an altered or already-patched input")
endif()
message(STATUS "Exact locked input patched at four release sites; altered input rejected")
