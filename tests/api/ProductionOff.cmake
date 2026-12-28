# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
file(MAKE_DIRECTORY "${BINARY}")
execute_process(COMMAND "${CMAKE_COMMAND}" -S "${ROOT}" -B "${BINARY}" -G Ninja
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF "-DWGC_INPUT_DIR=${INPUTS}"
  "-DCMAKE_C_COMPILER=${CC}" "-DCMAKE_CXX_COMPILER=${CXX}"
  RESULT_VARIABLE result OUTPUT_FILE "${BINARY}/configure.log" ERROR_FILE "${BINARY}/configure-error.log")
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Production OFF configure failed (${result}); see ${BINARY}/configure*.log")
endif()
execute_process(COMMAND "${CMAKE_COMMAND}" --build "${BINARY}" --verbose -j4
  RESULT_VARIABLE result OUTPUT_FILE "${BINARY}/build.log" ERROR_FILE "${BINARY}/build-error.log")
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Production OFF build failed (${result}); see ${BINARY}/build*.log")
endif()
file(READ "${BINARY}/compile_commands.json" commands)
if(commands MATCHES "${ROOT}/tests/")
  message(FATAL_ERROR "Test source compiled with BUILD_TESTING=OFF")
endif()
set(ARCHIVE "${BINARY}/libwireguard-client.a")
include("${ROOT}/cmake/checks/CheckProductionArchive.cmake")
execute_process(COMMAND "${NM}" -g --defined-only --format=posix "${ARCHIVE}"
  RESULT_VARIABLE result OUTPUT_VARIABLE symbols ERROR_VARIABLE errors)
if(NOT result EQUAL 0 OR NOT symbols MATCHES "(^|\n)wgc_error_name T ")
  message(FATAL_ERROR "Production archive lacks public C error-name definition: ${errors}")
endif()
message(STATUS "Production OFF configures/builds; no test units; real public C export; archive isolation passed")
