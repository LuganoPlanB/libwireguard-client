# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
file(READ "${CMAKE_CURRENT_LIST_DIR}/../../deps.lock" lock)
string(JSON count LENGTH "${lock}" dependencies)
math(EXPR last "${count} - 1")
# Never reuse a destination: stale files or symlinks must not redirect a write.
string(RANDOM LENGTH 24 ALPHABET 0123456789abcdef nonce)
set(work_dir "${TEST_DIR}-${nonce}")
if(EXISTS "${work_dir}" OR IS_SYMLINK "${work_dir}")
  message(FATAL_ERROR "Scratch path already exists: ${work_dir}")
endif()
file(MAKE_DIRECTORY "${work_dir}/inputs")
set(found FALSE)
foreach(index RANGE 0 ${last})
  string(JSON name GET "${lock}" dependencies ${index} name)
  string(JSON archive GET "${lock}" dependencies ${index} archive)
  # COPY preserves symlinks; configure_file COPYONLY copies the source bytes.
  configure_file("${WGC_INPUT_DIR}/${archive}" "${work_dir}/inputs/${archive}" COPYONLY)
  if(IS_SYMLINK "${work_dir}/inputs/${archive}")
    message(FATAL_ERROR "Scratch archive must be a regular byte copy")
  endif()
  if(name STREQUAL DEPENDENCY)
    file(APPEND "${work_dir}/inputs/${archive}" "deliberate test corruption\n")
    set(found TRUE)
  endif()
endforeach()
if(NOT found)
  message(FATAL_ERROR "Unknown test dependency: ${DEPENDENCY}")
endif()
# Configure the real entry point, whose integrity gate precedes project().
execute_process(COMMAND "${CMAKE_COMMAND}" -S "${CMAKE_CURRENT_LIST_DIR}"
  -B "${work_dir}/build" "-DWGC_INPUT_DIR=${work_dir}/inputs" -DBUILD_TESTING=OFF
  RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE error TIMEOUT 10)
if(result EQUAL 0 OR NOT "${output}${error}" MATCHES "Locked input mismatch: ${DEPENDENCY}:")
  message(FATAL_ERROR "Expected ${DEPENDENCY} integrity rejection; exit=${result}: ${output}${error}")
endif()
if(EXISTS "${work_dir}/build/build.ninja" OR EXISTS "${work_dir}/build/Makefile")
  message(FATAL_ERROR "Corrupt input reached build generation")
endif()
message(STATUS "Rejected corrupted ${DEPENDENCY} before build generation")
file(REMOVE_RECURSE "${work_dir}")
