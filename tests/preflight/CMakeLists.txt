# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
project(wgc_preflight LANGUAGES C CXX)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR
   NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  message(FATAL_ERROR "The preflight requires native Linux x86_64")
endif()
if(CMAKE_CROSSCOMPILING)
  message(FATAL_ERROR "The preflight must run natively")
endif()

include(CTest)
find_package(Threads REQUIRED)
find_path(SODIUM_INCLUDE_DIR sodium.h REQUIRED)
set(saved_library_suffixes "${CMAKE_FIND_LIBRARY_SUFFIXES}")
set(CMAKE_FIND_LIBRARY_SUFFIXES .a)
find_library(SODIUM_ARCHIVE NAMES sodium REQUIRED)
set(CMAKE_FIND_LIBRARY_SUFFIXES "${saved_library_suffixes}")
add_library(preflight_sodium STATIC IMPORTED)
set_target_properties(preflight_sodium PROPERTIES
  IMPORTED_LOCATION "${SODIUM_ARCHIVE}"
  INTERFACE_INCLUDE_DIRECTORIES "${SODIUM_INCLUDE_DIR}")
find_program(READELF_EXECUTABLE readelf REQUIRED)

add_library(preflight STATIC smoke.cpp)
target_compile_features(preflight PRIVATE cxx_std_20)
set_target_properties(preflight PROPERTIES CXX_EXTENSIONS OFF)
target_include_directories(preflight PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(preflight PRIVATE Threads::Threads preflight_sodium)

add_executable(preflight_c consumer.c)
set_target_properties(preflight_c PROPERTIES
  C_STANDARD 17 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
target_link_libraries(preflight_c PRIVATE preflight)

add_executable(preflight_cpp consumer.cpp)
target_compile_features(preflight_cpp PRIVATE cxx_std_20)
set_target_properties(preflight_cpp PROPERTIES CXX_EXTENSIONS OFF)
target_link_libraries(preflight_cpp PRIVATE preflight)

if(BUILD_TESTING)
  foreach(consumer IN ITEMS c cpp)
    add_test(NAME preflight_${consumer} COMMAND preflight_${consumer})
    add_test(NAME preflight_${consumer}_elf
      COMMAND "${CMAKE_COMMAND}" "-DREADELF=${READELF_EXECUTABLE}"
        "-DEXECUTABLE=$<TARGET_FILE:preflight_${consumer}>"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/check_elf.cmake")
    set_tests_properties(preflight_${consumer} preflight_${consumer}_elf
      PROPERTIES LABELS baseline TIMEOUT 10)
  endforeach()
endif()
