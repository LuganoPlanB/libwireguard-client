# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(udp_flows flow.cpp)
target_include_directories(udp_flows PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src")
wgc_configure_cpp_target(udp_flows TEST)
target_link_libraries(udp_flows PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(udp_flows wireguard-client)
add_executable(udp_pressure pressure.cpp)
target_include_directories(udp_pressure PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include")
wgc_configure_cpp_target(udp_pressure TEST)
target_link_libraries(udp_pressure PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
target_link_options(udp_pressure PRIVATE "LINKER:--wrap=poll" "LINKER:--wrap=wgc_private_udp_recv" "LINKER:--wrap=wgc_private_udp_send")
add_dependencies(udp_pressure wireguard-client)
if(WGC_INTEROP_LAB_BINARY)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME datagrams-harness-readiness COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/harness_readiness.py")
  set_tests_properties(datagrams-harness-readiness PROPERTIES LABELS datagrams TIMEOUT 5 ENVIRONMENT PYTHONDONTWRITEBYTECODE=1)
  add_test(NAME datagrams-flow-ownership
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:udp_flows>"
      --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(datagrams-flow-ownership PROPERTIES LABELS datagrams TIMEOUT 90 ENVIRONMENT WG_INLINE_CRYPTO=1)
  foreach(mtu IN ITEMS 576 1280 1420)
    add_test(NAME datagrams-cold-${mtu} COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:udp_flows>" --mode "cold-${mtu}" --expected-checks 8
      --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(datagrams-cold-${mtu} PROPERTIES LABELS datagrams TIMEOUT 90 ENVIRONMENT WG_INLINE_CRYPTO=1)
  endforeach()
  foreach(mode IN ITEMS loss pressure reuse generation)
    set(count 2)
    if(mode STREQUAL pressure)
      set(count 10)
    elseif(mode STREQUAL generation)
      set(count 3)
    endif()
    add_test(NAME datagrams-${mode} COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:udp_pressure>" --mode "${mode}" --expected-checks "${count}"
      --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(datagrams-${mode} PROPERTIES LABELS datagrams TIMEOUT 90 ENVIRONMENT WG_INLINE_CRYPTO=1)
  endforeach()
endif()
