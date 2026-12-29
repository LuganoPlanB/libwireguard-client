# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

include(ExternalProject)
if(WIN32)
  include("${CMAKE_CURRENT_LIST_DIR}/windows/Engine.cmake")
  set(WGC_SODIUM_PREFIX "${WGC_DEP_ROOT}/sodium-install")
  wgc_register_files(VENDOR ${WGC_WINDOWS_ENGINE_SOURCES} ${WGC_WINDOWS_LWIP_SOURCES})
  wgc_register_files(DEPENDENCY_PORT "${CMAKE_CURRENT_LIST_DIR}/ports/lwip/lwipopts.h"
    "${CMAKE_CURRENT_LIST_DIR}/ports/lwip/arch/cc.h" "${CMAKE_CURRENT_LIST_DIR}/windows/lwip/arch/cc.h")
  wgc_register_files(TEST "${PROJECT_SOURCE_DIR}/tests/link/dependency_smoke.c"
    "${PROJECT_SOURCE_DIR}/tests/link/dependency_smoke.cpp"
    "${PROJECT_SOURCE_DIR}/tests/link/consumer_c.c" "${PROJECT_SOURCE_DIR}/tests/link/consumer_cpp.cpp"
    "${PROJECT_SOURCE_DIR}/tests/link/collision.c" "${PROJECT_SOURCE_DIR}/tests/link/consumer_probe.h")
  return()
endif()
if(WGC_MUSL)
  set(sodium_env "LDFLAGS=-static")
  set(sodium_host "--host=${WGC_HOST_TRIPLE}")
elseif(CMAKE_CROSSCOMPILING OR NOT CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
  message(FATAL_ERROR "Dependencies currently require native Linux GCC or Clang")
endif()
find_program(WGC_MAKE NAMES gmake make REQUIRED)

# Only verified local archives enter this tree. Reconfiguration starts clean:
# edited extracts or old ExternalProject stamps cannot masquerade as the pin.
set(WGC_DEP_ROOT "${CMAKE_CURRENT_BINARY_DIR}/private-deps")
include("${CMAKE_CURRENT_LIST_DIR}/PrepareDependencies.cmake")
wgc_prepare_dependency_root("${WGC_DEP_ROOT}" "${WGC_INPUT_DIR}")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/deps.lock" lock)
foreach(index RANGE 0 2)
  string(JSON archive GET "${lock}" dependencies ${index} archive)
  file(ARCHIVE_EXTRACT INPUT "${WGC_INPUT_DIR}/${archive}" DESTINATION "${WGC_DEP_ROOT}/source")
endforeach()
set(nt "${WGC_DEP_ROOT}/source/noisetun")
set(lw "${WGC_DEP_ROOT}/source/lwip")
set(WGC_PATCH_NOISETUN "${nt}")
include("${CMAKE_CURRENT_LIST_DIR}/ports/noisetun/SecureTeardown.cmake")
set(WGC_SODIUM_BUILD "${WGC_DEP_ROOT}/sodium-build")
set(WGC_SODIUM_PREFIX "${WGC_DEP_ROOT}/sodium-install")
file(MAKE_DIRECTORY "${WGC_SODIUM_PREFIX}/include")
ExternalProject_Add(wgc_sodium_build
  PREFIX "${WGC_DEP_ROOT}/sodium-project"
  SOURCE_DIR "${WGC_DEP_ROOT}/source/libsodium-1.0.23"
  BINARY_DIR "${WGC_SODIUM_BUILD}"
  DOWNLOAD_COMMAND "" UPDATE_COMMAND "" PATCH_COMMAND ""
  CONFIGURE_COMMAND "${CMAKE_COMMAND}" -E env ${sodium_env} "CC=${CMAKE_C_COMPILER}" "CFLAGS=${WGC_SODIUM_CFLAGS}"
    <SOURCE_DIR>/configure ${sodium_host} --disable-shared --enable-static --with-pic "--prefix=${WGC_SODIUM_PREFIX}"
  BUILD_COMMAND "${CMAKE_COMMAND}" "-DMAKE=${WGC_MAKE}" "-DBUILD=${WGC_SODIUM_BUILD}"
    "-DLAUNCHER=${CMAKE_C_COMPILER_LAUNCHER}" -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/BuildSodium.cmake"
  INSTALL_COMMAND "${WGC_MAKE}" install
  BUILD_BYPRODUCTS "${WGC_SODIUM_PREFIX}/lib/libsodium.a")
add_library(wgc_sodium STATIC IMPORTED)
set_target_properties(wgc_sodium PROPERTIES IMPORTED_LOCATION "${WGC_SODIUM_PREFIX}/lib/libsodium.a")
add_dependencies(wgc_sodium wgc_sodium_build)

# Keep upstream language, crypto backend and worker implementation unchanged.
set(WGC_ENGINE_SOURCES
  src/crypto/wg_crypto.c src/noise/wg_noise.c src/noise/wg_keypair.c
  src/session/wg_session.c src/peer/wg_peer.c src/peer/wg_allowedips.c
  src/peer/wg_peerlookup.c src/peer/wg_indextable.c
  src/transport/wg_transport.c src/replay/wg_replay.c src/cookie/wg_cookie.c
  src/ratelimiter/wg_ratelimiter.c src/timers/wg_timers.c
  src/device/wg_device.c src/device/wg_pools.c src/device/wg_prev_queue.c
  src/device/wg_queue.c src/device/wg_spsc.c src/device/wg_logger.c
  src/workers/wg_send.c src/workers/wg_receive.c src/workers/wg_handshake.c
  src/tun/wg_tun.c)
list(TRANSFORM WGC_ENGINE_SOURCES PREPEND "${nt}/")
wgc_vendor_c_objects(wgc_noisetun ${WGC_ENGINE_SOURCES})
target_compile_definitions(wgc_noisetun PRIVATE _POSIX_C_SOURCE=200809L WG_MEMORY_CONSTRAINED=1)
if(WGC_MUSL)
  # musl exposes cpu_set_t in sched.h only with GNU extensions.
  target_compile_definitions(wgc_noisetun PRIVATE _GNU_SOURCE)
endif()
# A bounded, benchmark-only comparison uses the pin's supported resource knob.
# Normal builds retain the previously qualified 1024-element profile verbatim.
if(DEFINED WGC_BENCHMARK_POOL_CAP)
  if(NOT WGC_BUILD_BENCHMARKS OR NOT WGC_BENCHMARK_POOL_CAP MATCHES "^(256|512|1024)$")
    message(FATAL_ERROR "WGC_BENCHMARK_POOL_CAP requires benchmarks and 256, 512 or 1024")
  endif()
  target_compile_definitions(wgc_noisetun PRIVATE WG_POOL_MAX_ELEMENTS=${WGC_BENCHMARK_POOL_CAP})
endif()
target_compile_options(wgc_noisetun PRIVATE -ffunction-sections -fdata-sections -Wall
  -Werror=implicit-function-declaration -Werror=incompatible-pointer-types)
target_include_directories(wgc_noisetun PRIVATE "${nt}/include" "${nt}/src" "${WGC_SODIUM_PREFIX}/include")
target_link_libraries(wgc_noisetun PRIVATE Threads::Threads)
add_dependencies(wgc_noisetun wgc_sodium_build)

set(WGC_LWIP_SOURCES
  src/core/init.c src/core/def.c src/core/inet_chksum.c src/core/ip.c
  src/core/mem.c src/core/memp.c src/core/netif.c src/core/pbuf.c src/core/sys.c
  src/core/tcp.c src/core/tcp_in.c src/core/tcp_out.c src/core/timeouts.c src/core/udp.c
  src/core/ipv4/icmp.c src/core/ipv4/ip4.c src/core/ipv4/ip4_addr.c
  src/core/ipv6/icmp6.c src/core/ipv6/ip6.c src/core/ipv6/ip6_addr.c src/core/ipv6/nd6.c)
list(TRANSFORM WGC_LWIP_SOURCES PREPEND "${lw}/")
wgc_vendor_c_objects(wgc_lwip ${WGC_LWIP_SOURCES})
target_compile_definitions(wgc_lwip PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(wgc_lwip PRIVATE -ffunction-sections -fdata-sections -Wall
  -Werror=implicit-function-declaration -Werror=incompatible-pointer-types)
target_include_directories(wgc_lwip PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip"
  "${lw}/src/include" "${WGC_SODIUM_PREFIX}/include")
add_dependencies(wgc_lwip wgc_sodium_build)
# Archive extraction restores old source mtimes. The freshly written ownership
# marker invalidates all external CMake objects on each successful configure,
# including objects previously compiled from a modified private extract.
set_property(SOURCE ${WGC_ENGINE_SOURCES} ${WGC_LWIP_SOURCES} APPEND PROPERTY
  OBJECT_DEPENDS "${WGC_DEP_ROOT}/.wgc-owned")
wgc_register_files(DEPENDENCY_PORT "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip/lwipopts.h"
  "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ports/lwip/arch/cc.h")
# Register even when testing is disabled so source registration stays complete.
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/tests/link/dependency_smoke.c"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/link/dependency_smoke.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/link/consumer_c.c" "${CMAKE_CURRENT_SOURCE_DIR}/tests/link/consumer_cpp.cpp"
  "${CMAKE_CURRENT_SOURCE_DIR}/tests/link/collision.c" "${CMAKE_CURRENT_SOURCE_DIR}/tests/link/consumer_probe.h")
