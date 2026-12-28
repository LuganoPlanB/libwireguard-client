# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(consumer_ownership ownership.cpp)
target_include_directories(consumer_ownership PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/examples/portable-client")
target_link_libraries(consumer_ownership PRIVATE portable_network "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(consumer_ownership wireguard-client)
wgc_configure_cpp_target(consumer_ownership TEST)
find_package(Python3 REQUIRED COMPONENTS Interpreter)
add_executable(consumer_autonomous autonomous.cpp)
wgc_configure_cpp_target(consumer_autonomous TEST)
find_program(WGC_OBJDUMP objdump REQUIRED)
set(tls_audit)
if(TARGET portable-tls)
  find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
  add_library(consumer_lookup_guard SHARED lookup_guard.cpp)
  add_executable(consumer_lookup_control lookup_control.cpp)
  wgc_configure_cpp_target(consumer_lookup_guard TEST)
  wgc_configure_cpp_target(consumer_lookup_control TEST)
  add_executable(consumer_tls_autonomous tls_autonomous.cpp)
  target_link_libraries(consumer_tls_autonomous PRIVATE OpenSSL::Crypto)
  wgc_configure_cpp_target(consumer_tls_autonomous TEST)
  list(APPEND tls_audit --tls "$<TARGET_FILE:portable-tls>" --tls-negative "$<TARGET_FILE:consumer_tls_autonomous>")
endif()
add_test(NAME application-network-audit COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/audit.py"
  --source "${PROJECT_SOURCE_DIR}/examples/portable-client" --objects "${PROJECT_BINARY_DIR}/examples/portable-client"
  --nm "${CMAKE_NM}" --objdump "${WGC_OBJDUMP}" --cpp "$<TARGET_FILE:portable-client>"
  --c "$<TARGET_FILE:portable-c17>" --negative "$<TARGET_FILE:consumer_autonomous>"
  --evidence-directory "${CMAKE_CURRENT_BINARY_DIR}/audit" ${tls_audit})
set_tests_properties(application-network-audit PROPERTIES LABELS application TIMEOUT 15)
add_test(NAME application-input-errors COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/inputs.py"
  --cpp "$<TARGET_FILE:portable-client>" --c "$<TARGET_FILE:portable-c17>")
set_tests_properties(application-input-errors PROPERTIES LABELS application TIMEOUT 15)
if(WGC_INTEROP_LAB_BINARY)
  add_test(NAME application-portable-consumers COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
    --lab "${WGC_INTEROP_LAB_BINARY}" --cpp "$<TARGET_FILE:portable-client>" --c "$<TARGET_FILE:portable-c17>"
    --ownership "$<TARGET_FILE:consumer_ownership>" --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(application-portable-consumers PROPERTIES LABELS application TIMEOUT 100)
  if(TARGET portable-tls)
    add_test(NAME application-tls-streams COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tls_independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:portable-tls>" --work-directory "${CMAKE_CURRENT_BINARY_DIR}"
      --lookup-guard "$<TARGET_FILE:consumer_lookup_guard>" --lookup-control "$<TARGET_FILE:consumer_lookup_control>")
    set_tests_properties(application-tls-streams PROPERTIES LABELS application TIMEOUT 120)
    add_test(NAME application-tls-single-byte COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tls_independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:portable-tls>" --work-directory "${CMAKE_CURRENT_BINARY_DIR}" --chunk 1
      --lookup-guard "$<TARGET_FILE:consumer_lookup_guard>" --lookup-control "$<TARGET_FILE:consumer_lookup_control>")
    set_tests_properties(application-tls-single-byte PROPERTIES LABELS application TIMEOUT 120)
  endif()
endif()
