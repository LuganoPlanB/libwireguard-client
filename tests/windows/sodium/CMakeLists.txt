# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.21)
get_filename_component(WGC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
include("${WGC_ROOT}/cmake/probes/VerifyInputs.cmake")
wgc_verify_inputs("${WGC_INPUT_DIR}")
project(wgc_windows_sodium LANGUAGES C)
if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
include("${WGC_ROOT}/cmake/windows/Sodium.cmake")
wgc_windows_sodium()
include(CTest)
# Unchanged upstream functional tests: their harness compares against .exp and
# returns nonzero for mismatched vectors or failed runtime assertions.
set(vectors aead_chacha20poly1305 auth generichash scalarmult scalarmult2 sodium_core randombytes)
foreach(vector IN LISTS vectors)
  add_executable(sodium_${vector} "${WGC_SODIUM_SOURCE}/test/default/${vector}.c")
  target_include_directories(sodium_${vector} PRIVATE "${WGC_SODIUM_SOURCE}/test/quirks")
  target_compile_definitions(sodium_${vector} PRIVATE
    "TEST_SRCDIR=\"${WGC_SODIUM_SOURCE}/test/default\"" _CRT_SECURE_NO_WARNINGS)
  target_link_libraries(sodium_${vector} PRIVATE wgc_sodium)
  add_test(NAME sodium_${vector} COMMAND sodium_${vector})
  set_tests_properties(sodium_${vector} PROPERTIES TIMEOUT 60)
endforeach()
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/sodium-library.txt" "${WGC_SODIUM_LIBRARY}\n")
