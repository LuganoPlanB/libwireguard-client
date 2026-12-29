# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

set(WGC_CONTRACT_ROOT "${PROJECT_SOURCE_DIR}/tests/windows/contract")
wgc_register_files(TEST "${WGC_CONTRACT_ROOT}/config_inject.h" "${WGC_CONTRACT_ROOT}/peer.h")

# Keep the documented declarations and ownership example compiled in both
# public caller languages, as in the portable API contract suite.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/docs/api.md")
file(READ "${PROJECT_SOURCE_DIR}/docs/api.md" documentation)
set(specification "")
foreach(index RANGE 1 2)
  string(REGEX MATCH "```c\n([^`]*)```" block "${documentation}")
  if(NOT block)
    message(FATAL_ERROR "Expected two compiled C API specification blocks")
  endif()
  string(APPEND specification "${CMAKE_MATCH_1}\n")
  string(FIND "${documentation}" "${block}" offset)
  string(LENGTH "${block}" length)
  math(EXPR offset "${offset}+${length}")
  string(SUBSTRING "${documentation}" ${offset} -1 documentation)
endforeach()
if(documentation MATCHES "```c\n")
  message(FATAL_ERROR "Unexpected uncompiled C API specification block")
endif()
foreach(language IN ITEMS c cpp)
  set(source "${CMAKE_CURRENT_BINARY_DIR}/documented.${language}")
  file(WRITE "${source}" "${specification}")
  add_library(contract_documented_${language} OBJECT "${source}")
  wgc_configure_cpp_target(contract_documented_${language} TEST)
  set_target_properties(contract_documented_${language} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  target_include_directories(contract_documented_${language} PRIVATE "${PROJECT_SOURCE_DIR}/include")
  target_compile_options(contract_documented_${language} PRIVATE $<$<COMPILE_LANGUAGE:C>:/W4;/WX>)
endforeach()
add_custom_target(contract_documentation DEPENDS contract_documented_c contract_documented_cpp)
add_test(NAME windows-contract-documentation COMMAND "${CMAKE_COMMAND}" --build "${PROJECT_BINARY_DIR}" --target contract_documentation)
set_tests_properties(windows-contract-documentation PROPERTIES LABELS "windows-contract" TIMEOUT 30)

# Compile the original portable test sources and transform only their upstream
# references. The SDK target and its archive never contain these consumers.
function(wgc_contract_executable target)
  add_library(${target}_objects OBJECT ${ARGN})
  wgc_configure_cpp_target(${target}_objects TEST)
  set_target_properties(${target}_objects PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  target_compile_options(${target}_objects PRIVATE $<$<COMPILE_LANGUAGE:C>:/W4;/WX;/experimental:c11atomics>)
  target_compile_definitions(${target}_objects PRIVATE SODIUM_STATIC WIN32_LEAN_AND_MEAN NOMINMAX
    _WIN32_WINNT=0x0602 WG_MEMORY_CONSTRAINED=1 WGC_WINDOWS_CONTRACT_TEST=1)
  target_include_directories(${target}_objects PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
    "${PROJECT_SOURCE_DIR}/tests/api" "${WGC_BUNDLE_DIR}")
  target_include_directories(${target}_objects SYSTEM PRIVATE "${nt}/include" "${nt}/src"
    "${WGC_WINDOWS_LWIP_PORT}" "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include"
    "${WGC_SODIUM_PREFIX}/include" "${WGC_SODIUM_PREFIX}/include/sodium"
    "${WGC_DEP_ROOT}/source/libsodium-1.0.23/src/libsodium")
  add_dependencies(${target}_objects wgc_sodium_build)
  set(inputs "${CMAKE_CURRENT_BINARY_DIR}/${target}-consumers.json")
  # TARGET_OBJECTS is a list; emit one JSON string per object.
  file(GENERATE OUTPUT "${inputs}" CONTENT "[\"$<JOIN:$<TARGET_OBJECTS:${target}_objects>,\",\">\"]\n")
  set(library "${CMAKE_CURRENT_BINARY_DIR}/${target}-consumers.lib")
  add_custom_command(OUTPUT "${library}" "${library}.inventory.json"
    COMMAND "${WGC_CLIENT_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
      -File "${WGC_CONTRACT_ROOT}/Consumers.ps1" -VendorsFile "${CMAKE_CURRENT_BINARY_DIR}/client-vendors.json"
      -ConsumersFile "${inputs}" -NamespaceDirectory "${CMAKE_CURRENT_BINARY_DIR}/${target}-namespace"
      -Library "${library}" -Librarian "${CMAKE_AR}"
    DEPENDS ${target}_objects $<TARGET_OBJECTS:${target}_objects> "${inputs}" wireguard-client
      "${CMAKE_CURRENT_BINARY_DIR}/wireguard-client.lib" "${CMAKE_CURRENT_BINARY_DIR}/client-vendors.json"
      "${WGC_CONTRACT_ROOT}/Consumers.ps1" "${PROJECT_SOURCE_DIR}/cmake/windows/CoffNamespace.cs"
      "${WGC_CONTRACT_ROOT}/Observers.ps1"
      "${PROJECT_SOURCE_DIR}/cmake/windows/Namespace-Coff.ps1"
    VERBATIM)
  add_custom_target(${target}_archive DEPENDS "${library}" "${library}.inventory.json")
  add_executable(${target} "${WGC_CONTRACT_ROOT}/anchor.cpp")
  wgc_configure_cpp_target(${target} TEST)
  add_dependencies(${target} ${target}_archive)
  target_link_libraries(${target} PRIVATE "${library}" wireguard-client)
  target_link_options(${target} PRIVATE "/WHOLEARCHIVE:${library}")
endfunction()

foreach(kind IN ITEMS c snapshot)
  if(kind STREQUAL c)
    set(main "${PROJECT_SOURCE_DIR}/tests/api/config_harness.c")
  else()
    set(main "${PROJECT_SOURCE_DIR}/tests/api/config_snapshot.cpp")
  endif()
  wgc_contract_executable(contract_config_${kind} "${main}" "${WGC_CONTRACT_ROOT}/config_observer.cpp"
    "${WGC_CONTRACT_ROOT}/network_guard.cpp" "${PROJECT_SOURCE_DIR}/src/internal/config_backend.cpp")
  target_compile_options(contract_config_${kind}_objects PRIVATE "/FI${WGC_CONTRACT_ROOT}/config_inject.h")
endforeach()
foreach(case IN ITEMS validation allocation guard)
  set(argument "${case}")
  if(case STREQUAL validation)
    set(argument)
  endif()
  add_test(NAME windows-contract-config-${case} COMMAND contract_config_c ${argument})
  set_tests_properties(windows-contract-config-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 20)
endforeach()
foreach(case IN ITEMS ownership allocation replacement)
  add_test(NAME windows-contract-snapshot-${case} COMMAND contract_config_snapshot ${case})
  set_tests_properties(windows-contract-snapshot-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 20)
endforeach()
wgc_contract_executable(contract_policy "${PROJECT_SOURCE_DIR}/tests/policy/decisions.cpp"
  "${PROJECT_SOURCE_DIR}/tests/policy/engine_bridge.c" "${WGC_CONTRACT_ROOT}/network_guard.cpp")
wgc_contract_executable(contract_envelopes "${PROJECT_SOURCE_DIR}/tests/policy/envelopes.cpp"
  "${WGC_CONTRACT_ROOT}/network_guard.cpp")
wgc_contract_executable(contract_parity "${PROJECT_SOURCE_DIR}/tests/api/config_parity.cpp")
foreach(case IN ITEMS decisions engine-allowedips)
  add_test(NAME windows-contract-policy-${case} COMMAND contract_policy ${case})
  set_tests_properties(windows-contract-policy-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 30)
endforeach()
foreach(case IN ITEMS ip-envelopes related-errors flow-admission length-fuzz)
  add_test(NAME windows-contract-policy-${case} COMMAND contract_envelopes ${case})
  set_tests_properties(windows-contract-policy-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 30)
endforeach()
add_test(NAME windows-contract-config-parity COMMAND contract_parity)
set_tests_properties(windows-contract-config-parity PROPERTIES LABELS "windows-contract" TIMEOUT 20)
wgc_contract_executable(contract_owner "${WGC_CONTRACT_ROOT}/owner.cpp")
wgc_contract_executable(contract_packets "${WGC_CONTRACT_ROOT}/packets.cpp" "${PROJECT_SOURCE_DIR}/tests/owner/vendor_driver.c")
add_test(NAME windows-contract-packets COMMAND contract_packets)
set_tests_properties(windows-contract-packets PROPERTIES LABELS "windows-contract" TIMEOUT 30)
foreach(case IN ITEMS queues timers deadlines faults)
  add_test(NAME windows-contract-owner-${case} COMMAND contract_owner ${case})
  set_tests_properties(windows-contract-owner-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 30)
endforeach()
# Execute every original portable owner/packet case on native Windows. ELF
# linker wrappers become isolated source-level call-boundary substitutions.
wgc_contract_executable(contract_owner_portable "${PROJECT_SOURCE_DIR}/tests/owner/runtime.cpp"
  "${PROJECT_SOURCE_DIR}/tests/owner/vendor_driver.c" "${WGC_CONTRACT_ROOT}/owner_injected.cpp"
  "${WGC_CONTRACT_ROOT}/runtime_injected.cpp" "${WGC_CONTRACT_ROOT}/network_guard.cpp")
wgc_contract_executable(contract_packets_portable "${PROJECT_SOURCE_DIR}/tests/owner/packets.cpp"
  "${PROJECT_SOURCE_DIR}/tests/owner/vendor_driver.c" "${WGC_CONTRACT_ROOT}/packets_injected.c"
  "${WGC_CONTRACT_ROOT}/runtime_injected.cpp" "${WGC_CONTRACT_ROOT}/network_guard.cpp")
foreach(case IN ITEMS idle routing timers producers contention restart failure bounds fairness clock-failure admission ordering timer-bounds)
  add_test(NAME windows-contract-portable-owner-${case} COMMAND contract_owner_portable ${case})
  set_tests_properties(windows-contract-portable-owner-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 30)
endforeach()
foreach(case IN ITEMS chains queues allocation close contention batches)
  add_test(NAME windows-contract-portable-packets-${case} COMMAND contract_packets_portable ${case})
  set_tests_properties(windows-contract-portable-packets-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 30)
endforeach()
wgc_contract_executable(contract_boundary "${PROJECT_SOURCE_DIR}/tests/api/boundary_harness.c"
  "${PROJECT_SOURCE_DIR}/tests/api/boundary_double.cpp" "${WGC_CONTRACT_ROOT}/boundary_wait.cpp"
  "${WGC_CONTRACT_ROOT}/network_guard.cpp")
foreach(case IN ITEMS entry callback worker guard)
  add_test(NAME windows-contract-boundary-${case} COMMAND contract_boundary ${case})
  set_tests_properties(windows-contract-boundary-${case} PROPERTIES LABELS "windows-contract" TIMEOUT 30)
endforeach()
add_test(NAME windows-contract-api-symbols COMMAND "${WGC_CLIENT_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
  -File "${WGC_CONTRACT_ROOT}/Symbols.ps1" -Library "$<TARGET_FILE:wireguard-client>")
set_tests_properties(windows-contract-api-symbols PROPERTIES LABELS "windows-contract" TIMEOUT 60)
wgc_contract_executable(contract_peer "${WGC_CONTRACT_ROOT}/peer.c")
wgc_contract_executable(contract_lifecycle "${WGC_CONTRACT_ROOT}/lifecycle.c"
  "${WGC_CONTRACT_ROOT}/lifecycle.cpp" "${WGC_CONTRACT_ROOT}/identity.c")
wgc_contract_executable(contract_lifecycle_faults "${WGC_CONTRACT_ROOT}/lifecycle.c"
  "${WGC_CONTRACT_ROOT}/lifecycle.cpp" "${WGC_CONTRACT_ROOT}/identity.c" "${WGC_CONTRACT_ROOT}/engine_injected.c")
wgc_contract_executable(contract_lifecycle_teardown "${WGC_CONTRACT_ROOT}/lifecycle.c"
  "${WGC_CONTRACT_ROOT}/lifecycle.cpp" "${WGC_CONTRACT_ROOT}/identity.c" "${WGC_CONTRACT_ROOT}/engine_injected.c"
  "${WGC_CONTRACT_ROOT}/tunnel_injected.cpp" "${WGC_CONTRACT_ROOT}/runtime_injected.cpp"
  "${PROJECT_SOURCE_DIR}/tests/integration/lifetime_driver.c")
target_compile_definitions(contract_lifecycle_teardown_objects PRIVATE WGC_CONTRACT_TEARDOWN=1)
foreach(mode IN ITEMS inline workers)
  if(mode STREQUAL inline)
    set(inline 1)
  else()
    set(inline 0)
  endif()
  foreach(case IN ITEMS lifecycle psk progress stale cancel wrong-key silent ownership cycles faults)
    add_test(NAME windows-contract-${case}-${mode} COMMAND contract_lifecycle ${case} "$<TARGET_FILE:contract_peer>")
    set_tests_properties(windows-contract-${case}-${mode} PROPERTIES LABELS "windows-contract" TIMEOUT 90 ENVIRONMENT "WG_INLINE_CRYPTO=${inline}")
  endforeach()
  add_test(NAME windows-contract-c-faults-${mode} COMMAND contract_lifecycle_faults c-faults "$<TARGET_FILE:contract_peer>")
  set_tests_properties(windows-contract-c-faults-${mode} PROPERTIES LABELS "windows-contract" TIMEOUT 45 ENVIRONMENT "WG_INLINE_CRYPTO=${inline}")
  foreach(case IN ITEMS readiness gate gate-wait gate-signal gate-clock delayed stack suspend self loss late-loss cleanup-pressure)
    add_test(NAME windows-contract-teardown-${case}-${mode} COMMAND contract_lifecycle_teardown ${case} "$<TARGET_FILE:contract_peer>")
    set_tests_properties(windows-contract-teardown-${case}-${mode} PROPERTIES LABELS "windows-contract" TIMEOUT 45 ENVIRONMENT "WG_INLINE_CRYPTO=${inline}")
  endforeach()
endforeach()
