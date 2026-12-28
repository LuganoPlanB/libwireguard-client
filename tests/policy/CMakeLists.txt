# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(policy_decisions decisions.cpp engine_bridge.c
  "${PROJECT_SOURCE_DIR}/tests/platform/network_guard.cpp")
set_target_properties(policy_decisions PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(policy_decisions TEST)
target_compile_options(policy_decisions PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
target_compile_definitions(policy_decisions PRIVATE _POSIX_C_SOURCE=200809L WG_MEMORY_CONSTRAINED=1)
target_include_directories(policy_decisions PRIVATE "${PROJECT_SOURCE_DIR}/include"
  "${PROJECT_SOURCE_DIR}/src" "${PROJECT_SOURCE_DIR}/tests/api"
  "${WGC_BUNDLE_DIR}" "${nt}/include" "${nt}/src")
target_link_libraries(policy_decisions PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(policy_decisions wireguard-client)
foreach(api IN ITEMS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall)
  target_link_options(policy_decisions PRIVATE "LINKER:--wrap=${api}")
endforeach()

add_executable(policy_envelopes envelopes.cpp "${PROJECT_SOURCE_DIR}/tests/platform/network_guard.cpp")
wgc_configure_cpp_target(policy_envelopes TEST)
target_include_directories(policy_envelopes PRIVATE "${PROJECT_SOURCE_DIR}/include"
  "${PROJECT_SOURCE_DIR}/src" "${PROJECT_SOURCE_DIR}/tests/api")
target_link_libraries(policy_envelopes PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(policy_envelopes wireguard-client)
foreach(api IN ITEMS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall)
  target_link_options(policy_envelopes PRIVATE "LINKER:--wrap=${api}")
endforeach()
foreach(case IN ITEMS ip-envelopes related-errors flow-admission length-fuzz)
  add_test(NAME policy-${case} COMMAND policy_envelopes "${case}")
  set_tests_properties(policy-${case} PROPERTIES LABELS policy TIMEOUT 30)
endforeach()
foreach(case IN ITEMS decisions engine-allowedips)
  add_test(NAME policy-${case} COMMAND policy_decisions "${case}")
  set_tests_properties(policy-${case} PROPERTIES LABELS policy TIMEOUT 20)
endforeach()
