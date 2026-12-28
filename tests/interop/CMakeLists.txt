# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

# Explicit opt-in: normal library builds never download or build a Go toolchain.
set(WGC_INTEROP_LAB_BINARY "" CACHE FILEPATH "Prebuilt pinned standalone reference lab")
if(WGC_INTEROP_LAB_BINARY)
  if(NOT EXISTS "${WGC_INTEROP_LAB_BINARY}")
    message(FATAL_ERROR "WGC_INTEROP_LAB_BINARY does not exist")
  endif()
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME interop-peer-readiness
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/readiness.py"
      --binary "${WGC_INTEROP_LAB_BINARY}" --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(interop-peer-readiness PROPERTIES LABELS interop TIMEOUT 60)
  add_test(NAME interop-isolated-consumer
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/isolated.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --archive "${WGC_ARCHIVE_PATH}"
      --header "${PROJECT_SOURCE_DIR}/include/wireguard_client.h"
      --example "${PROJECT_SOURCE_DIR}/examples/echo"
      --work-directory "${CMAKE_CURRENT_BINARY_DIR}" --build-type "${CMAKE_BUILD_TYPE}"
      --compiler "${CMAKE_CXX_COMPILER}")
  set_tests_properties(interop-isolated-consumer PROPERTIES LABELS interop TIMEOUT 120)
endif()
