# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(lifecycle lifecycle.cpp peer.c thread_observer.cpp)
target_include_directories(lifecycle PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${nt}/include" "${WGC_SODIUM_PREFIX}/include")
target_compile_definitions(lifecycle PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(lifecycle PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
set_target_properties(lifecycle PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(lifecycle TEST)
target_link_libraries(lifecycle PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(lifecycle wireguard-client)
foreach(entry IN ITEMS eventfd pthread_create pthread_join socket wgc_engine_create wgc_engine_configure wgc_engine_up _Znwm _Znam)
  target_link_options(lifecycle PRIVATE "LINKER:--wrap=${entry}")
endforeach()

add_executable(teardown teardown.cpp lifetime_driver.c thread_observer.cpp)
target_include_directories(teardown PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${nt}/include" "${nt}/src" "${WGC_SODIUM_PREFIX}/include"
  "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include")
target_compile_definitions(teardown PRIVATE _GNU_SOURCE _POSIX_C_SOURCE=200809L)
target_compile_options(teardown PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
set_target_properties(teardown PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(teardown TEST)
target_link_libraries(teardown PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(teardown wireguard-client)
foreach(entry IN ITEMS calloc free posix_memalign pthread_create pthread_join socket clock_gettime
    wgc_private_sodium_memzero wgc_engine_create
    _ZN3wgc5Owner5startERKNS_10ConfigViewENS_14OwnerCallbacksE _ZNK3wgc5Owner5readyEv
    _ZN3wgc6Engine6submitENS_6PacketE _ZN3wgc8platform5Event10initializeEv
    _ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE _ZN3wgc8platform5Event6signalEv
    _ZN3wgc8platform5Mutex4lockEv
    _ZN3wgc8platform5Clock10initializeEv _ZNK3wgc8platform5Clock3nowERNS_8DeadlineE
    _ZN3wgc8platform3Udp7receiveESt4spanISt4byteLm18446744073709551615EERmNS_8DeadlineERKNS0_12CancellationE)
  target_link_options(teardown PRIVATE "LINKER:--wrap=${entry}")
endforeach()
foreach(mode IN ITEMS cycles concurrent-close failed-peer-queue failed-peer-timer readiness cleanup-pressure
    gate gate-wait gate-signal gate-clock delayed loss late-loss stack suspend self join-control)
  add_test(NAME lifecycle-teardown-${mode} COMMAND teardown "${mode}")
  set_tests_properties(lifecycle-teardown-${mode} PROPERTIES LABELS lifecycle TIMEOUT 120 ENVIRONMENT WG_INLINE_CRYPTO=1)
endforeach()
add_test(NAME lifecycle-teardown-patch-integrity COMMAND "${CMAKE_COMMAND}"
  "-DROOT=${PROJECT_SOURCE_DIR}" "-DBINARY=${CMAKE_CURRENT_BINARY_DIR}" "-DINPUTS=${WGC_INPUT_DIR}"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/VerifyTeardownPatch.cmake")
set_tests_properties(lifecycle-teardown-patch-integrity PROPERTIES LABELS lifecycle TIMEOUT 10)
foreach(mode IN ITEMS handshake psk wrong-key silent layout concurrent join-control failure-1 failure-2 failure-3 failure-4 failure-5 failure-6 failure-7)
  add_test(NAME lifecycle-${mode} COMMAND lifecycle "${mode}")
  set_tests_properties(lifecycle-${mode} PROPERTIES LABELS lifecycle TIMEOUT 40 ENVIRONMENT WG_INLINE_CRYPTO=1)
endforeach()
# Exercise the pinned worker pipeline independently of its environment default.
add_test(NAME lifecycle-handshake-workers COMMAND lifecycle handshake)
set_tests_properties(lifecycle-handshake-workers PROPERTIES LABELS lifecycle TIMEOUT 40 ENVIRONMENT WG_INLINE_CRYPTO=0)
foreach(kind IN ITEMS 1 2 7)
  add_test(NAME lifecycle-failure-workers-${kind} COMMAND lifecycle "failure-${kind}")
  set_tests_properties(lifecycle-failure-workers-${kind} PROPERTIES LABELS lifecycle TIMEOUT 40 ENVIRONMENT WG_INLINE_CRYPTO=0)
endforeach()
