# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(outer_udp udp.cpp vendor_driver.c ../platform/shared_contract.cpp)
target_include_directories(outer_udp PRIVATE "${PROJECT_SOURCE_DIR}/src" "${nt}/include")
target_compile_definitions(outer_udp PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(outer_udp PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
set_target_properties(outer_udp PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(outer_udp TEST)
target_link_libraries(outer_udp PRIVATE wgc_bind wgc_bind_bridge wgc_linux Threads::Threads)
wgc_require_production_backend(outer_udp)
foreach(api IN ITEMS socket bind connect setsockopt getsockname poll recvmsg send clock_gettime
    getaddrinfo gethostbyname gethostbyname2 socketpair sendto sendmsg listen accept)
  target_link_options(outer_udp PRIVATE "LINKER:--wrap=${api}")
endforeach()
add_test(NAME outer-udp-imports COMMAND "${CMAKE_COMMAND}"
  "-DNM=${CMAKE_NM}" "-DOBJECTS=$<TARGET_OBJECTS:wgc_linux>"
  "-DBIND_OBJECTS=$<TARGET_OBJECTS:wgc_bind>;$<TARGET_OBJECTS:wgc_bind_bridge>"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckImports.cmake")
set_tests_properties(outer-udp-imports PROPERTIES LABELS outer-udp TIMEOUT 5)
foreach(case IN ITEMS udp-invalid-lengths ipv4 ipv6 faults interrupted cancel cycles vendor-ipv4 vendor-ipv6
    vendor-batches-ipv4 vendor-batches-ipv6 endpoints-ipv4 endpoints-ipv6 socket-loss-ipv4 socket-loss-ipv6
    source-fields-ipv4 source-fields-ipv6 receive-errors-ipv4 receive-errors-ipv6 drop-recovery-ipv4 drop-recovery-ipv6)
  add_test(NAME outer-udp-${case} COMMAND outer_udp "${case}")
  set_tests_properties(outer-udp-${case} PROPERTIES LABELS outer-udp TIMEOUT 20)
endforeach()
