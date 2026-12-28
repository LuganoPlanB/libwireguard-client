# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.21)
project(wgc_windows_abi LANGUAGES C CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Windows" OR NOT MSVC OR
   NOT CMAKE_C_COMPILER_ID STREQUAL "MSVC" OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" OR
   NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CROSSCOMPILING)
  message(FATAL_ERROR "WGC_ABI_TARGET: native Windows x64 MSVC is required")
endif()
if(NOT CMAKE_BUILD_TYPE MATCHES "^(Debug|Release)$" OR NOT CMAKE_GENERATOR STREQUAL "Ninja")
  message(FATAL_ERROR "Use Ninja with a separate Debug or Release build directory")
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
get_filename_component(WGC_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../../.." ABSOLUTE)
include(CTest)

add_library(abi_library STATIC probe.cpp)
add_executable(abi_c consumer.c)
add_executable(abi_cpp consumer.cpp)
foreach(target IN ITEMS abi_library abi_c abi_cpp)
  target_include_directories(${target} PRIVATE "${WGC_ROOT}/include")
  set_target_properties(${target} PROPERTIES
    C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF
    CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
  target_compile_options(${target} PRIVATE /W4 /WX
    $<$<COMPILE_LANGUAGE:CXX>:/permissive-;/Zc:__cplusplus;/EHsc>)
  target_compile_definitions(${target} PRIVATE "WGC_ABI_DEBUG=$<IF:$<CONFIG:Debug>,1,0>")
endforeach()
foreach(target IN ITEMS abi_c abi_cpp)
  target_link_libraries(${target} PRIVATE abi_library)
  set_target_properties(${target} PROPERTIES LINKER_LANGUAGE CXX)
  add_test(NAME ${target} COMMAND ${target})
  set_tests_properties(${target} PROPERTIES TIMEOUT 10)
endforeach()
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/artifacts.txt"
  CONTENT "$<TARGET_FILE:abi_library>\n$<TARGET_FILE:abi_c>\n$<TARGET_FILE:abi_cpp>\n")
