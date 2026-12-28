# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)

# Call before project()/enable_language() in every dependency build entry point.
# This verifier is deliberately offline: a missing input never triggers a fetch.
function(wgc_verify_inputs input_dir)
  if(NOT IS_DIRECTORY "${input_dir}")
    message(FATAL_ERROR "WGC_INPUT_DIR must name the offline archive directory")
  endif()
  file(READ "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../deps.lock" lock)
  string(JSON schema GET "${lock}" schema)
  if(NOT schema EQUAL 1)
    message(FATAL_ERROR "Unsupported deps.lock schema: ${schema}")
  endif()
  string(JSON count LENGTH "${lock}" dependencies)
  math(EXPR last "${count} - 1")
  foreach(index RANGE 0 ${last})
    string(JSON name GET "${lock}" dependencies ${index} name)
    string(JSON revision GET "${lock}" dependencies ${index} revision)
    string(JSON archive GET "${lock}" dependencies ${index} archive)
    string(JSON expected GET "${lock}" dependencies ${index} sha256)
    if(NOT EXISTS "${input_dir}/${archive}")
      message(FATAL_ERROR "Missing locked input: ${archive}")
    endif()
    file(SHA256 "${input_dir}/${archive}" actual)
    if(NOT actual STREQUAL expected)
      message(FATAL_ERROR "Locked input mismatch: ${name}: expected ${expected}, got ${actual}")
    endif()
    message(STATUS "Verified ${name} ${revision} SHA256=${actual}")
  endforeach()
endfunction()

if(CMAKE_SCRIPT_MODE_FILE STREQUAL CMAKE_CURRENT_LIST_FILE)
  wgc_verify_inputs("${WGC_INPUT_DIR}")
endif()
