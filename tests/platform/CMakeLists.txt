# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
project(wgc_platform_contract LANGUAGES C CXX)
include(CTest)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/Portability.cmake")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
find_program(WGC_CCACHE ccache)
if(WGC_CCACHE)
  foreach(language IN ITEMS C CXX)
    if(NOT DEFINED CMAKE_${language}_COMPILER_LAUNCHER)
      set(CMAKE_${language}_COMPILER_LAUNCHER "${WGC_CCACHE}")
    endif()
  endforeach()
endif()
wgc_select_backend(WGC_SELECTED_BACKEND)

get_filename_component(WGC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
wgc_common_objects(wgc_api "${WGC_ROOT}/src/api.cpp")
target_include_directories(wgc_api PRIVATE "${WGC_ROOT}/include")
wgc_common_objects(wgc_api_operation "${WGC_ROOT}/src/internal/api_operation.cpp")
target_include_directories(wgc_api_operation PRIVATE "${WGC_ROOT}/include")
wgc_common_objects(wgc_config "${WGC_ROOT}/src/config.cpp")
target_include_directories(wgc_config PRIVATE "${WGC_ROOT}/include" "${WGC_ROOT}/src")
wgc_common_objects(wgc_policy "${WGC_ROOT}/src/policy.cpp")
target_include_directories(wgc_policy PRIVATE "${WGC_ROOT}/src")
wgc_common_objects(wgc_packet_validation "${WGC_ROOT}/src/packet_validation.cpp")
target_include_directories(wgc_packet_validation PRIVATE "${WGC_ROOT}/src")
wgc_register_files(COMMON "${WGC_ROOT}/src/packet_validation.hpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/internal/config_backend.cpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/bind.cpp" "${WGC_ROOT}/src/bind_bridge.c"
  "${WGC_ROOT}/src/bind_bridge.h")
wgc_register_files(COMMON "${WGC_ROOT}/src/bind.hpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/packets.cpp" "${WGC_ROOT}/src/packets_bridge.c"
  "${WGC_ROOT}/src/packets_bridge.h" "${WGC_ROOT}/src/owner.cpp")
wgc_register_files(COMMON "${WGC_ROOT}/src/packets.hpp")
wgc_register_files(COMMON "${WGC_ROOT}/src/tunnel.cpp" "${WGC_ROOT}/src/lifecycle_api.cpp")
wgc_register_files(COMMON "${WGC_ROOT}/src/stream_api.cpp" "${WGC_ROOT}/src/stream.hpp")
wgc_register_files(COMMON "${WGC_ROOT}/src/datagram_api.cpp" "${WGC_ROOT}/src/datagram.hpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/datagram.cpp")
wgc_register_files(COMMON "${WGC_ROOT}/src/resolver_api.cpp" "${WGC_ROOT}/src/dns.hpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/resolver.cpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/stream.cpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/engine.cpp" "${WGC_ROOT}/src/engine_bridge.c"
  "${WGC_ROOT}/src/engine_bridge.h")
wgc_register_files(BACKEND "${WGC_ROOT}/src/platform/linux/udp.cpp")
wgc_register_files(COMMON "${WGC_ROOT}/include/wireguard_client.h")
set(WGC_TEST_FILES values.cpp fake_runtime.cpp fake_contract.cpp shared_contract.cpp
  network_guard.cpp network_guard_test.cpp fake_control.hpp contract_cases.hpp network_guard.hpp
  linux_runtime.cpp linux_shutdown.cpp distribution_contract.cpp)
foreach(file IN LISTS WGC_TEST_FILES)
  wgc_register_files(TEST "${CMAKE_CURRENT_LIST_DIR}/${file}")
endforeach()
wgc_register_files(BACKEND "${WGC_ROOT}/src/platform/linux/runtime.cpp"
  "${WGC_ROOT}/src/platform/linux/native.hpp")
wgc_register_files(BACKEND "${WGC_ROOT}/src/platform/windows/native.hpp"
  "${WGC_ROOT}/src/platform/windows/runtime.cpp"
  "${WGC_ROOT}/src/platform/windows/udp.cpp")
# Explicit registration; each header is the first and only project include.
set(WGC_PRIVATE_INTERFACES types config policy packet engine owner tunnel runtime lwip_clock api_handles
  api_boundary api_operation config_backend)
wgc_register_files(ADAPTER "${WGC_ROOT}/src/internal/lwip_clock.cpp")
wgc_register_files(ADAPTER "${WGC_ROOT}/src/internal/lwip_address.hpp")
foreach(interface IN LISTS WGC_PRIVATE_INTERFACES)
  set(source "${CMAKE_CURRENT_BINARY_DIR}/isolate_${interface}.cpp")
  file(WRITE "${source}" "#include \"internal/${interface}.hpp\"\nint main() { return 0; }\n")
  add_executable(interface_${interface} "${source}")
  wgc_register_files(COMMON "${WGC_ROOT}/src/internal/${interface}.hpp")
  target_include_directories(interface_${interface} PRIVATE "${WGC_ROOT}/src" "${WGC_ROOT}/include")
  wgc_configure_cpp_target(interface_${interface} TEST)
  add_test(NAME portability-interface-${interface} COMMAND interface_${interface})
  set_tests_properties(portability-interface-${interface} PROPERTIES LABELS portability TIMEOUT 5)
endforeach()

set(resolver_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_resolver.cpp")
file(WRITE "${resolver_source}" "#include \"dns.hpp\"\nint main() { return 0; }\n")
add_executable(interface_resolver "${resolver_source}")
target_include_directories(interface_resolver PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_resolver TEST)
add_test(NAME portability-interface-resolver COMMAND interface_resolver)
set_tests_properties(portability-interface-resolver PROPERTIES LABELS portability TIMEOUT 5)

set(stream_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_stream.cpp")
file(WRITE "${stream_source}" "#include \"stream.hpp\"\nint main() { return 0; }\n")
add_executable(interface_stream "${stream_source}")
target_include_directories(interface_stream PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_stream TEST)
add_test(NAME portability-interface-stream COMMAND interface_stream)
set_tests_properties(portability-interface-stream PROPERTIES LABELS portability TIMEOUT 5)
set(datagram_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_datagram.cpp")
file(WRITE "${datagram_source}" "#include \"datagram.hpp\"\nint main() { return 0; }\n")
add_executable(interface_datagram "${datagram_source}")
target_include_directories(interface_datagram PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_datagram TEST)
add_test(NAME portability-interface-datagram COMMAND interface_datagram)
set_tests_properties(portability-interface-datagram PROPERTIES LABELS portability TIMEOUT 5)

foreach(language IN ITEMS c cpp)
  set(engine_bridge_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_engine_bridge.${language}")
  file(WRITE "${engine_bridge_source}" "#include \"engine_bridge.h\"\nint main(void) { return 0; }\n")
  add_executable(interface_engine_bridge_${language} "${engine_bridge_source}")
  target_include_directories(interface_engine_bridge_${language} PRIVATE "${WGC_ROOT}/src")
  set_target_properties(interface_engine_bridge_${language} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  target_compile_options(interface_engine_bridge_${language} PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  wgc_configure_cpp_target(interface_engine_bridge_${language} TEST)
  add_test(NAME portability-interface-engine-bridge-${language} COMMAND interface_engine_bridge_${language})
  set_tests_properties(portability-interface-engine-bridge-${language} PROPERTIES LABELS portability TIMEOUT 5)
endforeach()

# The snapshot header lives outside internal/; keep its consumer distinct from
# the borrowed internal/config.hpp view checked above.
set(bind_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_bind.cpp")
file(WRITE "${bind_source}" "#include \"bind.hpp\"\nint main() { return 0; }\n")
add_executable(interface_bind "${bind_source}")
target_include_directories(interface_bind PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_bind TEST)
add_test(NAME portability-interface-bind COMMAND interface_bind)
set_tests_properties(portability-interface-bind PROPERTIES LABELS portability TIMEOUT 5)
foreach(language IN ITEMS c cpp)
  set(bridge_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_bind_bridge.${language}")
  file(WRITE "${bridge_source}" "#include \"bind_bridge.h\"\nint main(void) { return 0; }\n")
  add_executable(interface_bind_bridge_${language} "${bridge_source}")
  target_include_directories(interface_bind_bridge_${language} PRIVATE "${WGC_ROOT}/src")
  set_target_properties(interface_bind_bridge_${language} PROPERTIES C_STANDARD 17
    C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  target_compile_options(interface_bind_bridge_${language} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  wgc_configure_cpp_target(interface_bind_bridge_${language} TEST)
  add_test(NAME portability-interface-bind-bridge-${language} COMMAND interface_bind_bridge_${language})
  set_tests_properties(portability-interface-bind-bridge-${language} PROPERTIES LABELS portability TIMEOUT 5)
endforeach()

set(snapshot_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_config_snapshot.cpp")
file(WRITE "${snapshot_source}" "#include \"config.hpp\"\nint main() { return 0; }\n")
add_executable(interface_config_snapshot "${snapshot_source}")
wgc_register_files(COMMON "${WGC_ROOT}/src/config.hpp")
target_include_directories(interface_config_snapshot PRIVATE "${WGC_ROOT}/src" "${WGC_ROOT}/include")
wgc_configure_cpp_target(interface_config_snapshot TEST)
add_test(NAME portability-interface-config_snapshot COMMAND interface_config_snapshot)
set_tests_properties(portability-interface-config_snapshot PROPERTIES LABELS portability TIMEOUT 5)

set(packet_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_packet_validation.cpp")
file(WRITE "${packet_source}" "#include \"packet_validation.hpp\"\nint main() { return 0; }\n")
add_executable(interface_packet_validation "${packet_source}")
target_include_directories(interface_packet_validation PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_packet_validation TEST)
add_test(NAME portability-interface-packet_validation COMMAND interface_packet_validation)
set_tests_properties(portability-interface-packet_validation PROPERTIES LABELS portability TIMEOUT 5)

set(packets_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_packets.cpp")
file(WRITE "${packets_source}" "#include \"packets.hpp\"\nint main() { return 0; }\n")
add_executable(interface_packets "${packets_source}")
target_include_directories(interface_packets PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_packets TEST)
add_test(NAME portability-interface-packets COMMAND interface_packets)
set_tests_properties(portability-interface-packets PROPERTIES LABELS portability TIMEOUT 5)
foreach(language IN ITEMS c cpp)
  set(packets_bridge_source "${CMAKE_CURRENT_BINARY_DIR}/isolate_packets_bridge.${language}")
  file(WRITE "${packets_bridge_source}" "#include \"packets_bridge.h\"\nint main(void) { return 0; }\n")
  add_executable(interface_packets_bridge_${language} "${packets_bridge_source}")
  target_include_directories(interface_packets_bridge_${language} PRIVATE "${WGC_ROOT}/src")
  set_target_properties(interface_packets_bridge_${language} PROPERTIES C_STANDARD 17
    C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  target_compile_options(interface_packets_bridge_${language} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  wgc_configure_cpp_target(interface_packets_bridge_${language} TEST)
  add_test(NAME portability-interface-packets-bridge-${language} COMMAND interface_packets_bridge_${language})
  set_tests_properties(portability-interface-packets-bridge-${language} PROPERTIES LABELS portability TIMEOUT 5)
endforeach()

add_executable(interface_values values.cpp)
target_include_directories(interface_values PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_values TEST)
add_test(NAME portability-value-contract COMMAND interface_values)
set_tests_properties(portability-value-contract PROPERTIES LABELS portability TIMEOUT 5)

if(BUILD_TESTING)
  find_package(Threads REQUIRED)
  wgc_test_backend(wgc_test_fake_runtime fake_runtime.cpp)
  target_link_libraries(wgc_test_fake_runtime PRIVATE Threads::Threads)
  add_executable(runtime_contract fake_contract.cpp shared_contract.cpp network_guard.cpp)
  target_link_libraries(runtime_contract PRIVATE wgc_test_fake_runtime Threads::Threads)
  add_executable(network_guard_test network_guard_test.cpp network_guard.cpp)
  foreach(target IN ITEMS wgc_test_fake_runtime runtime_contract network_guard_test)
    target_include_directories(${target} PRIVATE "${WGC_ROOT}/src")
    if(NOT target STREQUAL "wgc_test_fake_runtime")
      wgc_configure_cpp_target(${target} TEST)
    endif()
  endforeach()
  set(WGC_GUARDED_APIS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall)
  foreach(api IN LISTS WGC_GUARDED_APIS)
    target_link_options(runtime_contract PRIVATE "LINKER:--wrap=${api}")
    target_link_options(network_guard_test PRIVATE "LINKER:--wrap=${api}")
  endforeach()
  set(WGC_RUNTIME_CASES clock-owner thread-join scoped-lock wake-before-wait
    cancel-before-wait udp-invalid-lengths virtual-clock signal-during-wait
    cancel-during-event cancel-during-udp cancel-multiple-waits deadline-expiry mutex-contention
    scripted-datagrams short-buffer invalid-receive-lengths socket-lifetimes failed-initialization)
  foreach(case IN LISTS WGC_RUNTIME_CASES)
    add_test(NAME portability-runtime-${case} COMMAND runtime_contract "${case}")
    set_tests_properties(portability-runtime-${case} PROPERTIES LABELS portability TIMEOUT 10)
  endforeach()
  add_test(NAME portability-network-guard COMMAND network_guard_test)
  add_test(NAME portability-fake-imports COMMAND "${CMAKE_COMMAND}"
    "-DNM=${CMAKE_NM}" "-DARCHIVE=$<TARGET_FILE:wgc_test_fake_runtime>"
    -P "${CMAKE_CURRENT_LIST_DIR}/CheckFakeImports.cmake")
  set_tests_properties(portability-network-guard portability-fake-imports
    PROPERTIES LABELS portability TIMEOUT 5)
endif()

# Linux primitives share the portable contracts; UDP remains in outer-udp.
if(BUILD_TESTING)
  wgc_platform_objects(wgc_linux_primitives "${WGC_ROOT}/src/platform/linux/runtime.cpp")
  target_include_directories(wgc_linux_primitives PRIVATE "${WGC_ROOT}/src")
  target_link_libraries(wgc_linux_primitives PRIVATE Threads::Threads)
  add_executable(linux_runtime linux_runtime.cpp shared_contract.cpp)
  target_include_directories(linux_runtime PRIVATE "${WGC_ROOT}/src")
  target_compile_definitions(linux_runtime PRIVATE WGC_RUNTIME_PRIMITIVES_ONLY=1)
  target_link_libraries(linux_runtime PRIVATE wgc_linux_primitives Threads::Threads)
  wgc_configure_cpp_target(linux_runtime TEST)
  wgc_require_production_backend(linux_runtime)
  foreach(api IN ITEMS eventfd pthread_create poll)
    target_link_options(linux_runtime PRIVATE "LINKER:--wrap=${api}")
  endforeach()
  foreach(case IN ITEMS clock-owner thread-join scoped-lock wake-before-wait
      cancel-before-wait cancel-during-wait signal-during-wait cancel-multiple-waits
      interrupted-wait descriptor-zero-reuse partial-startup move-assignment)
    add_test(NAME linux-port-${case} COMMAND linux_runtime "${case}")
    set_tests_properties(linux-port-${case} PROPERTIES LABELS linux-port TIMEOUT 10)
  endforeach()
  add_test(NAME linux-port-imports COMMAND "${CMAKE_COMMAND}"
    "-DNM=${CMAKE_NM}" "-DREADELF=${CMAKE_READELF}" "-DEXECUTABLE=$<TARGET_FILE:linux_runtime>"
    "-DOBJECT=$<TARGET_OBJECTS:wgc_linux_primitives>"
    -P "${CMAKE_CURRENT_LIST_DIR}/CheckLinuxImports.cmake")
  set_tests_properties(linux-port-imports PROPERTIES LABELS linux-port TIMEOUT 5)
  add_executable(linux_shutdown linux_shutdown.cpp)
  target_include_directories(linux_shutdown PRIVATE "${WGC_ROOT}/src")
  target_link_libraries(linux_shutdown PRIVATE wgc_linux_primitives Threads::Threads)
  target_link_options(linux_shutdown PRIVATE "LINKER:--wrap=poll")
  wgc_configure_cpp_target(linux_shutdown TEST)
  wgc_require_production_backend(linux_shutdown)
  foreach(case IN ITEMS race deadline cycles)
    add_test(NAME linux-port-shutdown-${case} COMMAND linux_shutdown "${case}")
    set_tests_properties(linux-port-shutdown-${case} PROPERTIES LABELS linux-port TIMEOUT 30)
  endforeach()

  # Exactly the same compiled common test and policy objects bind separately
  # to the fake and native runtime. No backend-dependent recompilation.
  add_library(distribution_common OBJECT distribution_contract.cpp)
  target_include_directories(distribution_common PRIVATE "${WGC_ROOT}/src")
  wgc_configure_cpp_target(distribution_common TEST)
  foreach(backend IN ITEMS fake linux)
    add_executable(distribution_${backend} $<TARGET_OBJECTS:distribution_common>)
    # All source registration/compile checks belong to distribution_common;
    # these targets perform final linkage only.
    set_target_properties(distribution_${backend} PROPERTIES LINKER_LANGUAGE CXX)
    target_link_libraries(distribution_${backend} PRIVATE wgc_policy Threads::Threads)
    if(backend STREQUAL "fake")
      target_link_libraries(distribution_${backend} PRIVATE wgc_test_fake_runtime)
    else()
      target_link_libraries(distribution_${backend} PRIVATE wgc_linux_primitives)
      wgc_require_production_backend(distribution_${backend})
    endif()
    add_test(NAME distribution-common-${backend} COMMAND distribution_${backend})
    set_tests_properties(distribution-common-${backend} PROPERTIES LABELS "distribution;portability" TIMEOUT 10)
  endforeach()
endif()

# A concrete common object makes import checks execute before production .cpp
# implementations exist. It only uses the real private value interface.
set(probe "${CMAKE_CURRENT_BINARY_DIR}/common_contract.cpp")
file(WRITE "${probe}" "#include \"${WGC_ROOT}/src/internal/types.hpp\"\nint wgc_portability_probe() { return static_cast<int>(wgc::Endpoint{}.port); }\n")
wgc_common_objects(common_contract "${probe}")
wgc_add_boundary_checks(portability ROOTS "${WGC_ROOT}/src" "${WGC_ROOT}/include" "${CMAKE_CURRENT_LIST_DIR}"
  COMMON_OBJECTS common_contract)

if(BUILD_TESTING)
  set(WGC_BOUNDARY_CASES clean host-independent unsupported-system unsupported-architecture
    unsupported-pointer compiled-abi native-include windows-include native-conditional native-type adapter-native-include
    resolver-import adapter-resolver-import posix-import windows-import unregistered-source two-backends
    two-native-backends raw-two-backends conditional-backends missing-backend production-test-backend
    leaked-settings language-override vendor-language-override gnu-extension archive-test-object)
  foreach(case IN LISTS WGC_BOUNDARY_CASES)
    add_test(NAME portability-boundary-${case} COMMAND "${CMAKE_COMMAND}"
      "-DCASE=${case}" "-DFIXTURE=${CMAKE_CURRENT_LIST_DIR}/boundary_fixture"
      "-DBINARY=${CMAKE_CURRENT_BINARY_DIR}/boundary-${case}"
      "-DMODULE=${WGC_ROOT}/cmake/Portability.cmake"
      "-DC_COMPILER=${CMAKE_C_COMPILER}" "-DCXX_COMPILER=${CMAKE_CXX_COMPILER}"
      "-DCXX_FLAGS=${CMAKE_CXX_FLAGS}" "-DMODE=${CMAKE_BUILD_TYPE}"
      "-DCTEST=${CMAKE_CTEST_COMMAND}"
      -P "${CMAKE_CURRENT_LIST_DIR}/RunBoundaryFixture.cmake")
    set_tests_properties(portability-boundary-${case} PROPERTIES LABELS portability TIMEOUT 40)
  endforeach()
endif()
