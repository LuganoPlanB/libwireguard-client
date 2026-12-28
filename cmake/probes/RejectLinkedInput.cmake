# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
file(READ "${CMAKE_CURRENT_LIST_DIR}/../../deps.lock" lock)
string(JSON count LENGTH "${lock}" dependencies)
math(EXPR last "${count} - 1")
string(RANDOM LENGTH 24 ALPHABET 0123456789abcdef nonce)
set(work_dir "${TEST_DIR}-${nonce}")
if(EXISTS "${work_dir}" OR IS_SYMLINK "${work_dir}")
  message(FATAL_ERROR "Scratch path already exists: ${work_dir}")
endif()
file(MAKE_DIRECTORY "${work_dir}/inputs" "${work_dir}/originals" "${work_dir}/stale/inputs")
foreach(index RANGE 0 ${last})
  string(JSON archive GET "${lock}" dependencies ${index} archive)
  configure_file("${WGC_INPUT_DIR}/${archive}" "${work_dir}/originals/${archive}" COPYONLY)
  # Only disposable originals are exposed to either the old or the fixed code.
  file(CREATE_LINK "${work_dir}/originals/${archive}" "${work_dir}/inputs/${archive}" SYMBOLIC)
  file(CREATE_LINK "${work_dir}/originals/${archive}" "${work_dir}/stale/inputs/${archive}" SYMBOLIC)
endforeach()

foreach(attempt RANGE 1 2)
  execute_process(COMMAND "${CMAKE_COMMAND}" "-DWGC_INPUT_DIR=${work_dir}/inputs"
    -DDEPENDENCY=libsodium "-DTEST_DIR=${work_dir}/stale"
    -P "${CMAKE_CURRENT_LIST_DIR}/RejectCorruptInput.cmake"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error TIMEOUT 10)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "Linked input test failed on attempt ${attempt}: ${output}${error}")
  endif()
  foreach(index RANGE 0 ${last})
    string(JSON archive GET "${lock}" dependencies ${index} archive)
    string(JSON expected GET "${lock}" dependencies ${index} sha256)
    file(SHA256 "${work_dir}/originals/${archive}" actual)
    if(NOT actual STREQUAL expected)
      message(FATAL_ERROR "Corruption test modified original ${archive} on attempt ${attempt}")
    endif()
    if(NOT IS_SYMLINK "${work_dir}/inputs/${archive}" OR
       NOT IS_SYMLINK "${work_dir}/stale/inputs/${archive}")
      message(FATAL_ERROR "Corruption test changed an input or stale symlink")
    endif()
  endforeach()
endforeach()
file(REMOVE_RECURSE "${work_dir}")
message(STATUS "Linked originals and stale output symlinks survived two corruption checks unchanged")
