# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.25)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(wgc_egress_controls LANGUAGES CXX)
  include(CTest)
  find_program(WGC_EGRESS_CCACHE ccache)
  if(WGC_EGRESS_CCACHE AND NOT DEFINED CMAKE_CXX_COMPILER_LAUNCHER)
    set(CMAKE_CXX_COMPILER_LAUNCHER "${WGC_EGRESS_CCACHE}")
  endif()
endif()
add_executable(egress_control control.cpp)
target_compile_features(egress_control PRIVATE cxx_std_20)
set_target_properties(egress_control PROPERTIES CXX_EXTENSIONS OFF)
target_compile_options(egress_control PRIVATE -Wall -Wextra -Wpedantic -Werror)
if(COMMAND wgc_configure_cpp_target)
  wgc_configure_cpp_target(egress_control TEST)
  add_executable(egress_coexist coexist.cpp)
  target_include_directories(egress_coexist PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/examples/portable-client")
  target_link_libraries(egress_coexist PRIVATE portable_network "${WGC_ARCHIVE_PATH}" Threads::Threads)
  add_dependencies(egress_coexist wireguard-client)
  wgc_configure_cpp_target(egress_coexist TEST)
endif()
find_package(Python3 REQUIRED COMPONENTS Interpreter)
if(TARGET portable-client AND TARGET portable-tls)
  add_test(NAME egress-example-options COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/options.py"
    --cpp "$<TARGET_FILE:portable-client>" --tls "$<TARGET_FILE:portable-tls>")
  set_tests_properties(egress-example-options PROPERTIES LABELS "egress;application" TIMEOUT 20 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
endif()
add_test(NAME egress-protected-parser COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/parser_controls.py")
set_tests_properties(egress-protected-parser PROPERTIES LABELS egress TIMEOUT 15 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
add_test(NAME egress-observer-validity COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/validity.py")
set_tests_properties(egress-observer-validity PROPERTIES LABELS egress TIMEOUT 15 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
add_test(NAME egress-power-correlation COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/power_controls.py")
set_tests_properties(egress-power-correlation PROPERTIES LABELS egress TIMEOUT 20 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
set(WGC_EGRESS_LAB_INPUT_DIR "" CACHE PATH "Explicit authenticated offline Debian guest inputs")
set(WGC_EGRESS_PROTECTED_BUNDLE "" CACHE PATH "Explicit public-SDK protected application and peer bundle")
if(WGC_EGRESS_LAB_INPUT_DIR)
  add_test(NAME egress-input-authentication COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/authentication.py"
    --inputs "${WGC_EGRESS_LAB_INPUT_DIR}" --work-directory "${CMAKE_CURRENT_BINARY_DIR}/authentication")
  set_tests_properties(egress-input-authentication PROPERTIES LABELS egress TIMEOUT 30 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
  add_test(NAME egress-observation-coverage COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_lab.py"
    --inputs "${WGC_EGRESS_LAB_INPUT_DIR}" --work-directory "${CMAKE_CURRENT_BINARY_DIR}/lab"
    --control "$<TARGET_FILE:egress_control>")
  set_tests_properties(egress-observation-coverage PROPERTIES LABELS egress TIMEOUT 360 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
  if(WGC_EGRESS_PROTECTED_BUNDLE)
    add_test(NAME egress-protected-use COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_lab.py"
      --inputs "${WGC_EGRESS_LAB_INPUT_DIR}" --work-directory "${CMAKE_CURRENT_BINARY_DIR}/protected-lab"
      --control "$<TARGET_FILE:egress_control>" --protected-bundle "${WGC_EGRESS_PROTECTED_BUNDLE}")
    set_tests_properties(egress-protected-use PROPERTIES LABELS egress TIMEOUT 360 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
  endif()
endif()

option(WGC_EGRESS_RUN_TRANSITIONS "Run the offline real-timer failure-transition matrix" OFF)
if(WGC_EGRESS_RUN_TRANSITIONS)
  if(NOT WGC_EGRESS_LAB_INPUT_DIR OR NOT WGC_EGRESS_PROTECTED_BUNDLE)
    message(FATAL_ERROR "Failure transitions require authenticated lab inputs and the public SDK bundle")
  endif()
  add_test(NAME egress-failure-transitions COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/run_lab.py"
    --inputs "${WGC_EGRESS_LAB_INPUT_DIR}" --work-directory "${CMAKE_CURRENT_BINARY_DIR}/transitions-lab"
    --control "$<TARGET_FILE:egress_control>" --protected-bundle "${WGC_EGRESS_PROTECTED_BUNDLE}" --transitions)
  set_tests_properties(egress-failure-transitions PROPERTIES LABELS "egress" TIMEOUT 360 ENVIRONMENT "PYTHONDONTWRITEBYTECODE=1")
endif()
