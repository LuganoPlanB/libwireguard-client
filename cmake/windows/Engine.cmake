# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
include_guard(GLOBAL)
if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" OR NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
  message(FATAL_ERROR "WGC_ENGINE_TARGET: native Windows x64 MSVC C++ required")
endif()
include("${CMAKE_CURRENT_LIST_DIR}/Sodium.cmake")
wgc_windows_sodium()
# Sodium prepared a fresh owned tree after all archives were verified.
set(WGC_DEP_ROOT "${CMAKE_CURRENT_BINARY_DIR}/private-deps")
file(READ "${CMAKE_CURRENT_LIST_DIR}/../../deps.lock" lock)
foreach(index RANGE 0 1)
  string(JSON archive GET "${lock}" dependencies ${index} archive)
  file(ARCHIVE_EXTRACT INPUT "${WGC_INPUT_DIR}/${archive}" DESTINATION "${WGC_DEP_ROOT}/source")
endforeach()
set(nt "${WGC_DEP_ROOT}/source/noisetun")
set(lw "${WGC_DEP_ROOT}/source/lwip")
set(WGC_PATCH_NOISETUN "${nt}")
include("${CMAKE_CURRENT_LIST_DIR}/../ports/noisetun/SecureTeardown.cmake")

# Same minimal core used by the accepted Linux dependency build. Do not select
# upstream's platform source groups: they include host bind, TUN and UAPI.
set(WGC_WINDOWS_ENGINE_SOURCES
  src/crypto/wg_crypto.c src/noise/wg_noise.c src/noise/wg_keypair.c
  src/session/wg_session.c src/peer/wg_peer.c src/peer/wg_allowedips.c
  src/peer/wg_peerlookup.c src/peer/wg_indextable.c
  src/transport/wg_transport.c src/replay/wg_replay.c src/cookie/wg_cookie.c
  src/ratelimiter/wg_ratelimiter.c src/timers/wg_timers.c
  src/device/wg_device.c src/device/wg_pools.c src/device/wg_prev_queue.c
  src/device/wg_queue.c src/device/wg_spsc.c src/device/wg_logger.c
  src/workers/wg_send.c src/workers/wg_receive.c src/workers/wg_handshake.c
  src/tun/wg_tun.c)
list(TRANSFORM WGC_WINDOWS_ENGINE_SOURCES PREPEND "${nt}/")
add_library(wgc_windows_engine STATIC ${WGC_WINDOWS_ENGINE_SOURCES})
target_include_directories(wgc_windows_engine PRIVATE "${nt}/include" "${nt}/src")
target_compile_definitions(wgc_windows_engine PRIVATE WG_MEMORY_CONSTRAINED=1 WG_USE_OPENSSL=0
  WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0602)
# These are the pin's own MSVC C17 atomics/warning settings.
target_compile_options(wgc_windows_engine PRIVATE /W4 /wd4100 /wd4200 /wd4996 /experimental:c11atomics)
target_link_libraries(wgc_windows_engine PRIVATE wgc_sodium ws2_32 synchronization)

set(WGC_WINDOWS_LWIP_SOURCES
  src/core/init.c src/core/def.c src/core/inet_chksum.c src/core/ip.c
  src/core/mem.c src/core/memp.c src/core/netif.c src/core/pbuf.c src/core/sys.c
  src/core/tcp.c src/core/tcp_in.c src/core/tcp_out.c src/core/timeouts.c src/core/udp.c
  src/core/ipv4/icmp.c src/core/ipv4/ip4.c src/core/ipv4/ip4_addr.c
  src/core/ipv6/icmp6.c src/core/ipv6/ip6.c src/core/ipv6/ip6_addr.c src/core/ipv6/nd6.c)
list(TRANSFORM WGC_WINDOWS_LWIP_SOURCES PREPEND "${lw}/")
add_library(wgc_windows_lwip STATIC ${WGC_WINDOWS_LWIP_SOURCES})
set(WGC_WINDOWS_LWIP_PORT "${CMAKE_CURRENT_LIST_DIR}/lwip")
target_include_directories(wgc_windows_lwip PRIVATE "${WGC_WINDOWS_LWIP_PORT}"
  "${CMAKE_CURRENT_LIST_DIR}/../ports/lwip" "${lw}/src/include")
target_compile_definitions(wgc_windows_lwip PRIVATE _CRT_SECURE_NO_WARNINGS)
target_compile_options(wgc_windows_lwip PRIVATE /W4)
target_link_libraries(wgc_windows_lwip PRIVATE wgc_sodium)
foreach(target IN ITEMS wgc_windows_engine wgc_windows_lwip)
  set_target_properties(${target} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  add_dependencies(${target} wgc_sodium_build)
endforeach()
