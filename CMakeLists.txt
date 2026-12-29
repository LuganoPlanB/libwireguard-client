# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
# This gate deliberately precedes compiler detection, extraction and any build.
include("${CMAKE_CURRENT_LIST_DIR}/cmake/probes/VerifyInputs.cmake")
wgc_verify_inputs("${WGC_INPUT_DIR}")
set(WGC_VERSION "0.1.0" CACHE STRING "SDK version without the tag prefix")
project(WireGuardClient VERSION ${WGC_VERSION} LANGUAGES C CXX)
if(CMAKE_SYSTEM_NAME STREQUAL "Windows" AND NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/SourcePaths.cmake")
include(CTest)
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Portability.cmake")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
wgc_select_backend(WGC_SELECTED_BACKEND)
find_package(Threads REQUIRED)
find_program(WGC_CCACHE ccache)
if(WGC_CCACHE)
  foreach(language IN ITEMS C CXX)
    if(NOT DEFINED CMAKE_${language}_COMPILER_LAUNCHER)
      set(CMAKE_${language}_COMPILER_LAUNCHER "${WGC_CCACHE}")
    endif()
  endforeach()
endif()
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Dependencies.cmake")
wgc_common_objects(wgc_api "${CMAKE_CURRENT_SOURCE_DIR}/src/api.cpp")
target_include_directories(wgc_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/src")
wgc_common_objects(wgc_api_operation "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/api_operation.cpp")
target_include_directories(wgc_api_operation PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include")
wgc_common_objects(wgc_config "${CMAKE_CURRENT_SOURCE_DIR}/src/config.cpp")
target_include_directories(wgc_config PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/src")
wgc_common_objects(wgc_policy "${CMAKE_CURRENT_SOURCE_DIR}/src/policy.cpp")
target_include_directories(wgc_policy PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
wgc_common_objects(wgc_packet_validation "${CMAKE_CURRENT_SOURCE_DIR}/src/packet_validation.cpp")
target_include_directories(wgc_packet_validation PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/packet_validation.hpp")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/include/wireguard_client.h")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/api_boundary.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/api_operation.hpp")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/config.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/config_backend.hpp")

set(WGC_BACKEND_TARGET wgc_linux)
if(WIN32)
  set(WGC_BACKEND_TARGET wgc_platform)
endif()
wgc_platform_objects(${WGC_BACKEND_TARGET} "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/${WGC_SELECTED_BACKEND}/runtime.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/${WGC_SELECTED_BACKEND}/udp.cpp")
target_include_directories(${WGC_BACKEND_TARGET} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
target_link_libraries(${WGC_BACKEND_TARGET} PRIVATE Threads::Threads)
if(WIN32)
  target_compile_definitions(${WGC_BACKEND_TARGET} PRIVATE WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0602)
endif()
wgc_vendor_adapter_objects(wgc_lwip_clock "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/lwip_clock.cpp")
target_include_directories(wgc_lwip_clock PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/lwip_clock.hpp")
wgc_register_files(ADAPTER "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/lwip_address.hpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/ip/dual_stack.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/ip/mtu.cpp")
wgc_register_files(BACKEND "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/linux/native.hpp")
wgc_register_files(BACKEND "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/linux/runtime.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/linux/udp.cpp")
wgc_register_files(BACKEND "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/windows/native.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/windows/runtime.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/src/platform/windows/udp.cpp")
foreach(header IN ITEMS types config policy packet engine owner tunnel runtime)
  wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/${header}.hpp")
endforeach()

include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Bundle.cmake")
wgc_vendor_adapter_objects(wgc_config_backend "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/config_backend.cpp")
target_include_directories(wgc_config_backend PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/include"
  "${WGC_BUNDLE_DIR}" "${WGC_SODIUM_PREFIX}/include" "${WGC_SODIUM_PREFIX}/include/sodium"
  "${WGC_DEP_ROOT}/source/libsodium-1.0.23/src/libsodium")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/internal/config_backend.cpp"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_api wgc_api_operation wgc_config wgc_config_backend wgc_policy wgc_packet_validation)
wgc_vendor_adapter_objects(wgc_bind "${CMAKE_CURRENT_SOURCE_DIR}/src/bind.cpp")
target_include_directories(wgc_bind PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
wgc_vendor_bridge_objects(wgc_bind_bridge "${CMAKE_CURRENT_SOURCE_DIR}/src/bind_bridge.c")
target_include_directories(wgc_bind_bridge PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${nt}/include")
if(NOT WIN32)
  target_compile_definitions(wgc_bind_bridge PRIVATE _POSIX_C_SOURCE=200809L)
  target_compile_options(wgc_bind_bridge PRIVATE -Wall -Wextra -Werror -pedantic-errors)
endif()
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/bind.hpp")
wgc_register_files(ADAPTER "${CMAKE_CURRENT_SOURCE_DIR}/src/bind_bridge.h")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_bind wgc_bind_bridge)
wgc_vendor_adapter_objects(wgc_packets "${CMAKE_CURRENT_SOURCE_DIR}/src/packets.cpp")
target_include_directories(wgc_packets PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include"
  "${WGC_SODIUM_PREFIX}/include")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/packets.cpp"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
wgc_vendor_bridge_objects(wgc_packets_bridge "${CMAKE_CURRENT_SOURCE_DIR}/src/packets_bridge.c")
target_include_directories(wgc_packets_bridge PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${nt}/include")
if(NOT WIN32)
  target_compile_definitions(wgc_packets_bridge PRIVATE _POSIX_C_SOURCE=200809L)
  target_compile_options(wgc_packets_bridge PRIVATE -Wall -Wextra -Werror -pedantic-errors)
endif()
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/packets.hpp")
wgc_register_files(ADAPTER "${CMAKE_CURRENT_SOURCE_DIR}/src/packets_bridge.h")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_packets wgc_packets_bridge)
wgc_vendor_adapter_objects(wgc_owner "${CMAKE_CURRENT_SOURCE_DIR}/src/owner.cpp")
target_include_directories(wgc_owner PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include" "${WGC_SODIUM_PREFIX}/include")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/owner.cpp"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_owner)
wgc_vendor_adapter_objects(wgc_stream "${CMAKE_CURRENT_SOURCE_DIR}/src/stream.cpp")
target_include_directories(wgc_stream PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include" "${WGC_SODIUM_PREFIX}/include")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/stream.cpp"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
wgc_common_objects(wgc_stream_api "${CMAKE_CURRENT_SOURCE_DIR}/src/stream_api.cpp")
target_include_directories(wgc_stream_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}/include")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/stream.hpp" "${CMAKE_CURRENT_SOURCE_DIR}/src/internal/api_handles.hpp")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_stream wgc_stream_api)
wgc_vendor_adapter_objects(wgc_datagram "${CMAKE_CURRENT_SOURCE_DIR}/src/datagram.cpp")
target_include_directories(wgc_datagram PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include" "${WGC_SODIUM_PREFIX}/include")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/datagram.cpp"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
wgc_common_objects(wgc_datagram_api "${CMAKE_CURRENT_SOURCE_DIR}/src/datagram_api.cpp")
target_include_directories(wgc_datagram_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}/include")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/datagram.hpp")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_datagram wgc_datagram_api)
wgc_vendor_adapter_objects(wgc_resolver "${CMAKE_CURRENT_SOURCE_DIR}/src/resolver.cpp")
target_include_directories(wgc_resolver PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${WGC_SODIUM_PREFIX}/include")
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/resolver.cpp"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
wgc_common_objects(wgc_resolver_api "${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_api.cpp")
target_include_directories(wgc_resolver_api PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}/include")
wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/src/dns.hpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/dns/parser.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/dns/transport.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/dns/candidates.cpp")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_resolver wgc_resolver_api)
wgc_common_objects(wgc_lifecycle_api "${CMAKE_CURRENT_SOURCE_DIR}/src/lifecycle_api.cpp")
wgc_common_objects(wgc_tunnel "${CMAKE_CURRENT_SOURCE_DIR}/src/tunnel.cpp")
wgc_vendor_adapter_objects(wgc_engine "${CMAKE_CURRENT_SOURCE_DIR}/src/engine.cpp")
foreach(target IN ITEMS wgc_lifecycle_api wgc_tunnel wgc_engine)
  target_include_directories(${target} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${CMAKE_CURRENT_SOURCE_DIR}/include")
endforeach()
wgc_vendor_bridge_objects(wgc_engine_bridge "${CMAKE_CURRENT_SOURCE_DIR}/src/engine_bridge.c")
target_include_directories(wgc_engine_bridge PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${nt}/include" "${nt}/src" "${WGC_SODIUM_PREFIX}/include")
if(NOT WIN32)
  target_compile_definitions(wgc_engine_bridge PRIVATE _GNU_SOURCE _POSIX_C_SOURCE=200809L)
  target_compile_options(wgc_engine_bridge PRIVATE -Wall -Wextra -Werror -pedantic-errors)
endif()
set_source_files_properties("${CMAKE_CURRENT_SOURCE_DIR}/src/engine_bridge.c"
  PROPERTIES OBJECT_DEPENDS "${WGC_BUNDLE_DIR}/vendor_prefix.h")
wgc_register_files(ADAPTER "${CMAKE_CURRENT_SOURCE_DIR}/src/engine_bridge.h")
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_lifecycle_api wgc_tunnel wgc_engine wgc_engine_bridge)
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/lifecycle.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/peer.c" "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/peer.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/teardown.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/lifetime_driver.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/lifetime_driver.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/thread_observer.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration/thread_observer.hpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp/dials.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp/flow.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp/echo_peer.c" "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp/echo_peer.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/examples/numeric_echo.c")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/examples/echo/main.cpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/owner/packets.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/owner/runtime.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/owner/vendor_driver.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/owner/vendor_driver.h")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/bind/udp.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/bind/vendor_driver.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/bind/vendor_driver.h")
# The source inventory remains complete in production-only configurations.
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/udp/flow.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/udp/pressure.cpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/header.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/header.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/boundary_control.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/boundary_harness.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/boundary_double.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/config_fixture.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/config_control.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/config_harness.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/config_observer.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/config_snapshot.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api/config_parity.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/platform/network_guard.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/platform/network_guard.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/platform/distribution_contract.cpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/policy/decisions.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/policy/envelopes.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/policy/engine_bridge.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/policy/engine_bridge.h")
option(WGC_BUILD_BENCHMARKS "Build controlled resource/throughput comparison consumers" OFF)
if(NOT WIN32)
  add_subdirectory(examples/portable-client)
else()
  wgc_register_files(COMMON "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/network.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/network.hpp")
  wgc_register_files(ADAPTER "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/main.cpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/profile.h"
    "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/transitions.hpp"
    "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/c17.c"
    "${CMAKE_CURRENT_SOURCE_DIR}/examples/portable-client/tls.cpp")
endif()
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/egress/control.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/egress/coexist.cpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/consumer.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/cycles.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/close_send.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/quiescence.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/quiescence.hpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/retirement.cpp")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/limits.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/limits_bridge.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress/limits_bridge.h")
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/empty.cpp" "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks/consumer.cpp")
if(WGC_BUILD_BENCHMARKS)
  add_subdirectory(benchmarks)
endif()
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer/ownership.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer/autonomous.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer/tls_autonomous.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer/lookup_guard.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer/lookup_control.cpp")
if(NOT WIN32)
  include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Install.cmake")
endif()
if(BUILD_TESTING AND NOT WIN32)
  add_subdirectory(tests/link)
  add_subdirectory(tests/api)
  add_subdirectory(tests/policy)
  add_subdirectory(tests/bind)
  add_subdirectory(tests/owner)
  add_subdirectory(tests/integration)
  add_subdirectory(tests/tcp)
  add_subdirectory(tests/interop)
  add_subdirectory(tests/udp)
  add_subdirectory(tests/ip)
  add_subdirectory(tests/dns)
  add_subdirectory(tests/consumer)
  add_subdirectory(tests/egress)
  add_subdirectory(tests/stress)
  add_subdirectory(tests/distribution)
endif()
if(WIN32)
  include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/windows/Client.cmake")
  include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/Install.cmake")
endif()
wgc_register_files(TEST
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/anchor.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/boundary_wait.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/config_inject.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/config_observer.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/engine_injected.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/identity.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/lifecycle.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/lifecycle.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/network_guard.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/owner.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/owner_aliases.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/owner_injected.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/packets.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/packets_injected.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/runtime_injected.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/teardown.hpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/tunnel_injected.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/peer.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract/peer.h")
wgc_add_boundary_checks(static-core ROOTS "${CMAKE_CURRENT_SOURCE_DIR}/src"
  "${CMAKE_CURRENT_SOURCE_DIR}/include" "${CMAKE_CURRENT_SOURCE_DIR}/tests/link"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/api" "${CMAKE_CURRENT_SOURCE_DIR}/tests/policy"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/bind"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/owner"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/dns"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/consumer"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/egress"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/stress"
  "${CMAKE_CURRENT_SOURCE_DIR}/benchmarks"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/integration"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/tcp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/udp" "${CMAKE_CURRENT_SOURCE_DIR}/tests/ip" "${CMAKE_CURRENT_SOURCE_DIR}/examples"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports" "${CMAKE_CURRENT_SOURCE_DIR}/tests/windows/contract")
wgc_map_registered_source_paths()
