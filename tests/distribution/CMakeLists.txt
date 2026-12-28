# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

if(NOT WGC_INTEROP_LAB_BINARY)
  return()
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
find_program(WGC_BWRAP bwrap)
find_program(WGC_PKG_CONFIG pkg-config)
# The required peer/isolation prerequisites are checked by the test, not skipped.
add_test(NAME distribution-relocated-sdk COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/relocated.py"
  --source "${PROJECT_SOURCE_DIR}" --build "${PROJECT_BINARY_DIR}"
  --work "${CMAKE_CURRENT_BINARY_DIR}" --config "$<CONFIG>"
  --lab "${WGC_INTEROP_LAB_BINARY}" --bwrap "${WGC_BWRAP}"
  --pkg-config "${WGC_PKG_CONFIG}" --cc "${CMAKE_C_COMPILER}" --cxx "${CMAKE_CXX_COMPILER}"
  --libdir "${CMAKE_INSTALL_LIBDIR}" --includedir "${CMAKE_INSTALL_INCLUDEDIR}"
  --datadir "${CMAKE_INSTALL_DATADIR}")
set_tests_properties(distribution-relocated-sdk PROPERTIES LABELS distribution TIMEOUT 180)
