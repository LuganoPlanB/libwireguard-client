# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(tcp_dials dials.cpp echo_peer.c ../integration/peer.c ../../examples/numeric_echo.c)
target_include_directories(tcp_dials PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${nt}/include" "${WGC_SODIUM_PREFIX}/include"
  "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include")
target_compile_definitions(tcp_dials PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(tcp_dials PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
set_target_properties(tcp_dials PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(tcp_dials TEST)
target_link_libraries(tcp_dials PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(tcp_dials wireguard-client)
foreach(entry IN ITEMS socket connect wgc_private_tcp_connect _ZN3wgc6Tunnel8end_callEv
    _ZN3wgc8platform5Mutex4lockEv
    _ZN3wgc6Stream9connectedENS_8DeadlineE
    _ZN3wgc5Owner14cancel_streamsEv
    _ZN3wgc8platform5Event6signalEv
    _ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE)
  target_link_options(tcp_dials PRIVATE "LINKER:--wrap=${entry}")
endforeach()

add_executable(tcp_flows flow.cpp echo_peer.c ../integration/peer.c)
target_include_directories(tcp_flows PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${nt}/include" "${WGC_SODIUM_PREFIX}/include"
  "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include")
target_compile_definitions(tcp_flows PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(tcp_flows PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
set_target_properties(tcp_flows PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(tcp_flows TEST)
target_link_libraries(tcp_flows PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(tcp_flows wireguard-client)
foreach(entry IN ITEMS socket connect wgc_private_tcp_write wgc_private_tcp_recv wgc_private_tcp_recved wgc_private_tcp_shutdown wgc_private_tcp_err wgc_private_tcp_abort
    wgc_private_tcp_output
    wgc_private_tcp_poll
    wgc_private_pbuf_free wgc_private_pbuf_alloc wgc_private_ip_input _ZN3wgc8platform5Mutex4lockEv
    _ZN3wgc8platform5Mutex8try_lockEv
    _ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE)
  target_link_options(tcp_flows PRIVATE "LINKER:--wrap=${entry}")
endforeach()
foreach(mode IN ITEMS duplex tiny slow pressure timed-ready cancel refusal aggregate aggregate-concurrent receive-heap mutex control output
    read-writer read-owner read-after-timeout retained-cancel retained-reset
    fin-lock close-tail-lock close-basic close-deferred close-native close-cancel close-parent close-reset close-simultaneous close-expiry close-lock close-late)
  add_test(NAME streams-flow-${mode} COMMAND tcp_flows "${mode}")
  set_tests_properties(streams-flow-${mode} PROPERTIES LABELS streams TIMEOUT 180 ENVIRONMENT WG_INLINE_CRYPTO=1)
endforeach()
foreach(mode IN ITEMS echo reorder refused unreachable denied cancel close retained release settle notify signal
    callback-timeout callback-cancel ready-cancel ready-success limit-control limit-slots limit-connect limit-expiry limit-cancel limit-close limit-budget)
  add_test(NAME streams-dial-${mode} COMMAND tcp_dials "${mode}")
  set_tests_properties(streams-dial-${mode} PROPERTIES LABELS streams TIMEOUT 40 ENVIRONMENT WG_INLINE_CRYPTO=1)
endforeach()
