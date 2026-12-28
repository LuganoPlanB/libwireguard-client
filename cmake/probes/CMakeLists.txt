# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
include("${CMAKE_CURRENT_LIST_DIR}/VerifyInputs.cmake")
wgc_verify_inputs("${WGC_INPUT_DIR}")
option(WGC_PROBE_DEVICE "Compile the locked engine with memory-only callbacks" OFF)
if(WGC_PROBE_DEVICE)
  project(wgc_dependency_inputs LANGUAGES C CXX)
else()
  project(wgc_dependency_inputs LANGUAGES NONE)
endif()

include(CTest)
if(BUILD_TESTING)
  add_test(NAME engine-fit-inputs-clean COMMAND "${CMAKE_COMMAND}"
    "-DWGC_INPUT_DIR=${WGC_INPUT_DIR}" -P "${CMAKE_CURRENT_SOURCE_DIR}/VerifyInputs.cmake")
  foreach(dependency IN ITEMS noisetun lwip libsodium)
    add_test(NAME engine-fit-inputs-corrupt-${dependency} COMMAND "${CMAKE_COMMAND}"
      "-DWGC_INPUT_DIR=${WGC_INPUT_DIR}" "-DDEPENDENCY=${dependency}"
      "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/corrupt-${dependency}"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/RejectCorruptInput.cmake")
  endforeach()
  add_test(NAME engine-fit-inputs-linked-source COMMAND "${CMAKE_COMMAND}"
    "-DWGC_INPUT_DIR=${WGC_INPUT_DIR}"
    "-DTEST_DIR=${CMAKE_CURRENT_BINARY_DIR}/linked-source"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/RejectLinkedInput.cmake")
  set_tests_properties(engine-fit-inputs-clean engine-fit-inputs-corrupt-noisetun
    engine-fit-inputs-corrupt-lwip engine-fit-inputs-corrupt-libsodium engine-fit-inputs-linked-source
    PROPERTIES LABELS engine-fit TIMEOUT 15)
endif()
if(WGC_PROBE_DEVICE)
  include("${CMAKE_CURRENT_SOURCE_DIR}/DeviceProbes.cmake")
endif()
