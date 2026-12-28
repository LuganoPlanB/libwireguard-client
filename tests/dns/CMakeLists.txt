# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(dns_parser parser.cpp)
target_include_directories(dns_parser PRIVATE "${PROJECT_SOURCE_DIR}/src")
wgc_configure_cpp_target(dns_parser TEST)
target_link_libraries(dns_parser PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(dns_parser wireguard-client)
add_test(NAME resolver-bounded-parser COMMAND dns_parser)
set_tests_properties(resolver-bounded-parser PROPERTIES LABELS resolver TIMEOUT 10)

add_executable(dns_transport transport.cpp)
target_include_directories(dns_transport PRIVATE "${PROJECT_SOURCE_DIR}/include")
wgc_configure_cpp_target(dns_transport TEST)
target_link_libraries(dns_transport PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(dns_transport wireguard-client)
foreach(entry IN ITEMS socket connect getaddrinfo gethostbyname gethostbyname2)
  target_link_options(dns_transport PRIVATE "LINKER:--wrap=${entry}")
endforeach()
target_link_options(dns_transport PRIVATE "LINKER:--wrap=wgc_private_udp_new_ip_type")
target_link_options(dns_transport PRIVATE "LINKER:--wrap=wgc_private_udp_send")
add_executable(dns_candidates candidates.cpp)
target_include_directories(dns_candidates PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src")
wgc_configure_cpp_target(dns_candidates TEST)
target_link_libraries(dns_candidates PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(dns_candidates wireguard-client)
foreach(entry IN ITEMS socket connect getaddrinfo gethostbyname gethostbyname2)
  target_link_options(dns_candidates PRIVATE "LINKER:--wrap=${entry}")
endforeach()
target_link_options(dns_candidates PRIVATE "LINKER:--wrap=_ZN3wgc6Engine6submitENS_6PacketE"
  "LINKER:--wrap=_ZN3wgc6Stream9connectedENS_8DeadlineE"
  "LINKER:--wrap=_ZN3wgc6Tunnel17resolve_addressesESt17basic_string_viewIcSt11char_traitsIcEENS_13AddressFamilyENS_8DeadlineESt4spanINS_7AddressELm18446744073709551615EERm")
if(WGC_INTEROP_LAB_BINARY)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  add_test(NAME resolver-inner-transport
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:dns_transport>"
      --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(resolver-inner-transport PROPERTIES LABELS resolver TIMEOUT 40)
  add_test(NAME resolver-candidate-policy
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:dns_candidates>"
      --mode policy --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(resolver-candidate-policy PROPERTIES LABELS resolver TIMEOUT 40)
endif()
