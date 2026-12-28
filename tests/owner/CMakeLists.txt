# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(owner_packets packets.cpp vendor_driver.c ../platform/network_guard.cpp)
target_include_directories(owner_packets PRIVATE "${PROJECT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${nt}/include" "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include")
target_compile_definitions(owner_packets PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(owner_packets PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
set_target_properties(owner_packets PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(owner_packets TEST)
target_link_libraries(owner_packets PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(owner_packets wireguard-client)
foreach(api IN ITEMS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall)
  target_link_options(owner_packets PRIVATE "LINKER:--wrap=${api}")
endforeach()
add_executable(owner_runtime runtime.cpp vendor_driver.c ../platform/network_guard.cpp)
target_include_directories(owner_runtime PRIVATE "${PROJECT_SOURCE_DIR}/src" "${WGC_BUNDLE_DIR}"
  "${nt}/include" "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${lw}/src/include"
  "${WGC_SODIUM_PREFIX}/include")
target_compile_definitions(owner_runtime PRIVATE _POSIX_C_SOURCE=200809L)
set_target_properties(owner_runtime PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(owner_runtime TEST)
target_link_libraries(owner_runtime PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(owner_runtime wireguard-client)
foreach(api IN ITEMS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall clock_gettime poll _ZN3wgc8platform5Mutex4lockEv _Znwm _Znam)
  target_link_options(owner_runtime PRIVATE "LINKER:--wrap=${api}")
endforeach()
foreach(entry IN ITEMS lwip_init sys_restart_timeouts sys_check_timeouts sys_timeouts_sleeptime
    sys_timeout sys_untimeout netif_add netif_set_default netif_set_up netif_set_down
    netif_set_link_up netif_set_link_down netif_remove ip4_route ip4_output_if
    pbuf_alloc pbuf_take pbuf_copy_partial pbuf_free ip_input)
  target_link_options(owner_runtime PRIVATE "LINKER:--wrap=wgc_private_${entry}")
endforeach()
foreach(case IN ITEMS idle routing timers producers contention restart failure bounds fairness clock-failure admission ordering timer-bounds)
  add_test(NAME packet-loop-owner-${case} COMMAND owner_runtime "${case}")
  set_tests_properties(packet-loop-owner-${case} PROPERTIES LABELS packet-loop TIMEOUT 20)
endforeach()
target_link_options(owner_packets PRIVATE "LINKER:--wrap=calloc" "LINKER:--wrap=free" "LINKER:--wrap=poll"
  "LINKER:--wrap=_ZN3wgc8platform5Mutex4lockEv" "LINKER:--wrap=_ZN3wgc8platform5Mutex8try_lockEv")
foreach(case IN ITEMS chains queues allocation close contention batches)
  add_test(NAME packet-loop-${case} COMMAND owner_packets "${case}")
  set_tests_properties(packet-loop-${case} PROPERTIES LABELS packet-loop TIMEOUT 20)
endforeach()
