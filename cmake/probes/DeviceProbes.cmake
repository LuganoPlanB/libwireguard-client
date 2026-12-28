# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
  message(FATAL_ERROR "Device feasibility probes support native Linux x86_64 only")
endif()
find_package(Threads REQUIRED)
find_program(WGC_READELF readelf REQUIRED)
find_program(WGC_CCACHE ccache)
if(WGC_CCACHE)
  foreach(language IN ITEMS C CXX)
    if(NOT DEFINED CMAKE_${language}_COMPILER_LAUNCHER)
      set(CMAKE_${language}_COMPILER_LAUNCHER "${WGC_CCACHE}")
    endif()
  endforeach()
endif()
if(NOT EXISTS "${WGC_SODIUM_PREFIX}/lib/libsodium.a" OR
   NOT EXISTS "${WGC_SODIUM_PREFIX}/include/sodium.h")
  message(FATAL_ERROR "WGC_SODIUM_PREFIX must contain the locked, built static libsodium")
endif()
add_library(probe_sodium STATIC IMPORTED)
set_target_properties(probe_sodium PROPERTIES
  IMPORTED_LOCATION "${WGC_SODIUM_PREFIX}/lib/libsodium.a"
  INTERFACE_INCLUDE_DIRECTORIES "${WGC_SODIUM_PREFIX}/include")

# Hashes were checked before project(). Fresh evidence builds use a clean
# binary directory; never use the fixture checkout as a mutable build input.
file(ARCHIVE_EXTRACT
  INPUT "${WGC_INPUT_DIR}/noisetun-ce8beedaca9533f500501e3037c7e74c171f74bb.tar"
  DESTINATION "${CMAKE_CURRENT_BINARY_DIR}/locked-source")
set(nt "${CMAKE_CURRENT_BINARY_DIR}/locked-source/noisetun")
set(engine_sources
  src/crypto/wg_crypto.c src/noise/wg_noise.c src/noise/wg_keypair.c
  src/session/wg_session.c src/peer/wg_peer.c src/peer/wg_allowedips.c
  src/peer/wg_peerlookup.c src/peer/wg_indextable.c
  src/transport/wg_transport.c src/replay/wg_replay.c src/cookie/wg_cookie.c
  src/ratelimiter/wg_ratelimiter.c src/timers/wg_timers.c
  src/device/wg_device.c src/device/wg_pools.c src/device/wg_prev_queue.c
  src/device/wg_queue.c src/device/wg_spsc.c src/device/wg_logger.c
  src/workers/wg_send.c src/workers/wg_receive.c src/workers/wg_handshake.c
  src/tun/wg_tun.c)
list(TRANSFORM engine_sources PREPEND "${nt}/")
add_library(probe_engine STATIC ${engine_sources})
set_target_properties(probe_engine PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
target_compile_definitions(probe_engine PRIVATE _POSIX_C_SOURCE=200809L WG_MEMORY_CONSTRAINED=1)
target_compile_options(probe_engine PRIVATE -Wall -Werror=implicit-function-declaration -Werror=incompatible-pointer-types)
target_include_directories(probe_engine PRIVATE "${nt}/include" "${nt}/src")
target_link_libraries(probe_engine PRIVATE probe_sodium Threads::Threads)

add_library(probe_bridge STATIC probe_bridge.c)
set_target_properties(probe_bridge PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
target_compile_definitions(probe_bridge PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(probe_bridge PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_include_directories(probe_bridge PRIVATE "${nt}/include")
target_link_libraries(probe_bridge PRIVATE probe_engine probe_sodium Threads::Threads)

add_executable(probe_c device_c.c)
set_target_properties(probe_c PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS NO)
target_compile_options(probe_c PRIVATE -Wall -Wextra -Wpedantic -Werror)
target_link_libraries(probe_c PRIVATE probe_bridge)
add_executable(probe_cpp device_cpp.cpp)
target_compile_features(probe_cpp PRIVATE cxx_std_20)
set_target_properties(probe_cpp PROPERTIES CXX_EXTENSIONS NO)
target_compile_options(probe_cpp PRIVATE -Wall -Wextra -Wpedantic -Werror -pedantic-errors)
target_link_libraries(probe_cpp PRIVATE probe_bridge Threads::Threads)

if(BUILD_TESTING)
  add_test(NAME engine-fit-device-c COMMAND probe_c)
  add_test(NAME engine-fit-device-cpp-inline COMMAND probe_cpp)
  add_test(NAME engine-fit-device-cpp-workers COMMAND probe_cpp)
  set_tests_properties(engine-fit-device-cpp-inline PROPERTIES ENVIRONMENT "WG_INLINE_CRYPTO=1")
  set_tests_properties(engine-fit-device-cpp-workers PROPERTIES ENVIRONMENT "WG_INLINE_CRYPTO=0")
  add_test(NAME engine-fit-device-imports COMMAND "${CMAKE_COMMAND}"
    "-DNM=${CMAKE_NM}" "-DREADELF=${WGC_READELF}"
    "-DENGINE=$<TARGET_FILE:probe_engine>" "-DC_EXE=$<TARGET_FILE:probe_c>"
    "-DCPP_EXE=$<TARGET_FILE:probe_cpp>" -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckDeviceImports.cmake")
  set_tests_properties(engine-fit-device-c engine-fit-device-cpp-inline engine-fit-device-cpp-workers
    engine-fit-device-imports PROPERTIES LABELS engine-fit TIMEOUT 20)
endif()
