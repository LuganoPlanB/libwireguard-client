# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
project(wgc_standalone_echo LANGUAGES CXX)
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
   NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
  message(FATAL_ERROR "This consumer is qualified only on Linux x86_64")
endif()
set(WGC_SDK_ROOT "" CACHE PATH "Directory containing include/wireguard_client.h and lib/libwireguard-client.a")
if(NOT EXISTS "${WGC_SDK_ROOT}/include/wireguard_client.h" OR
   NOT EXISTS "${WGC_SDK_ROOT}/lib/libwireguard-client.a")
  message(FATAL_ERROR "Supply the installed-style public header and static archive via WGC_SDK_ROOT")
endif()
find_package(Threads REQUIRED)
find_program(WGC_CCACHE ccache)
if(WGC_CCACHE AND NOT DEFINED CMAKE_CXX_COMPILER_LAUNCHER)
  set(CMAKE_CXX_COMPILER_LAUNCHER "${WGC_CCACHE}")
endif()
add_library(wgc-sdk STATIC IMPORTED)
set_target_properties(wgc-sdk PROPERTIES
  IMPORTED_LOCATION "${WGC_SDK_ROOT}/lib/libwireguard-client.a"
  INTERFACE_INCLUDE_DIRECTORIES "${WGC_SDK_ROOT}/include")
add_executable(wgc-echo main.cpp)
set_target_properties(wgc-echo PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
target_compile_options(wgc-echo PRIVATE -Wall -Wextra -Werror -pedantic-errors -pthread)
target_link_options(wgc-echo PRIVATE -pthread)
target_link_libraries(wgc-echo PRIVATE wgc-sdk Threads::Threads)
