# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

foreach(language IN ITEMS c cpp)
  add_executable(api_${language} "header.${language}")
  set_target_properties(api_${language} PROPERTIES C_STANDARD 17
    C_STANDARD_REQUIRED YES C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
  wgc_configure_cpp_target(api_${language} TEST)
  target_compile_options(api_${language} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  target_include_directories(api_${language} PRIVATE "${PROJECT_SOURCE_DIR}/include")
  target_link_libraries(api_${language} PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
  add_dependencies(api_${language} wireguard-client)
  add_test(NAME contract-header-${language} COMMAND api_${language})
  set_tests_properties(contract-header-${language} PROPERTIES LABELS contract TIMEOUT 10)
endforeach()

# Compile the exact documented declarations and example; never link deferred
# functions. CMake tracks documentation changes and regenerates these units.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${PROJECT_SOURCE_DIR}/docs/api.md")
file(READ "${PROJECT_SOURCE_DIR}/docs/api.md" documentation)
set(specification "")
foreach(index RANGE 1 2)
  string(REGEX MATCH "```c\n([^`]*)```" block "${documentation}")
  if(NOT block)
    message(FATAL_ERROR "Expected two compiled C API specification blocks")
  endif()
  string(APPEND specification "${CMAKE_MATCH_1}\n")
  string(FIND "${documentation}" "${block}" offset)
  string(LENGTH "${block}" length)
  math(EXPR offset "${offset}+${length}")
  string(SUBSTRING "${documentation}" ${offset} -1 documentation)
endforeach()
if(documentation MATCHES "```c\n")
  message(FATAL_ERROR "Unexpected uncompiled C API specification block")
endif()
foreach(language IN ITEMS c cpp)
  set(source "${CMAKE_CURRENT_BINARY_DIR}/documented.${language}")
  file(WRITE "${source}" "${specification}")
  add_library(api_docs_${language} OBJECT "${source}")
  set_target_properties(api_docs_${language} PROPERTIES C_STANDARD 17
    C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  wgc_configure_cpp_target(api_docs_${language} TEST)
  target_compile_options(api_docs_${language} PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  target_include_directories(api_docs_${language} PRIVATE "${PROJECT_SOURCE_DIR}/include")
endforeach()
add_custom_target(api_documentation DEPENDS api_docs_c api_docs_cpp)
add_test(NAME contract-documentation COMMAND "${CMAKE_COMMAND}" --build "${PROJECT_BINARY_DIR}"
  --target api_documentation)
set_tests_properties(contract-documentation PROPERTIES LABELS contract TIMEOUT 30)
add_test(NAME contract-production-off COMMAND "${CMAKE_COMMAND}"
  "-DROOT=${PROJECT_SOURCE_DIR}" "-DINPUTS=${WGC_INPUT_DIR}"
  "-DBINARY=${CMAKE_CURRENT_BINARY_DIR}/production-off"
  "-DCC=${CMAKE_C_COMPILER}" "-DCXX=${CMAKE_CXX_COMPILER}"
  "-DNM=${CMAKE_NM}" "-DAR=${CMAKE_AR}"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/ProductionOff.cmake")
set_tests_properties(contract-production-off PROPERTIES LABELS contract TIMEOUT 120)

# Link the exact production API object against a private throwing operation.
# No test definition or hook is compiled into that object or the archive.
add_executable(boundary_harness boundary_harness.c boundary_double.cpp
  "${PROJECT_SOURCE_DIR}/tests/platform/network_guard.cpp")
set_target_properties(boundary_harness PROPERTIES C_STANDARD 17
  C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(boundary_harness TEST)
target_compile_options(boundary_harness PRIVATE
  $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
target_include_directories(boundary_harness PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(boundary_harness PRIVATE wgc_api wgc_linux Threads::Threads)
target_link_libraries(boundary_harness PRIVATE "${WGC_ARCHIVE_PATH}")
add_dependencies(boundary_harness wireguard-client)
target_link_options(boundary_harness PRIVATE "LINKER:--wrap=poll"
  "LINKER:-Map=${CMAKE_CURRENT_BINARY_DIR}/boundary_harness.map")
foreach(api IN ITEMS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall)
  target_link_options(boundary_harness PRIVATE "LINKER:--wrap=${api}")
endforeach()
foreach(case IN ITEMS entry callback worker guard)
  add_test(NAME contract-boundary-${case} COMMAND boundary_harness "${case}")
  set_tests_properties(contract-boundary-${case} PROPERTIES LABELS contract TIMEOUT 15)
endforeach()
add_test(NAME contract-public-symbols COMMAND "${CMAKE_COMMAND}"
  "-DNM=${CMAKE_NM}" "-DARCHIVE=${WGC_ARCHIVE_PATH}"
  "-DAPI_OBJECT=$<TARGET_OBJECTS:wgc_api>"
  "-DBUILD=${PROJECT_BINARY_DIR}"
  "-DMAP=${CMAKE_CURRENT_BINARY_DIR}/boundary_harness.map"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckSymbols.cmake")
set_tests_properties(contract-public-symbols PROPERTIES LABELS contract TIMEOUT 15)

foreach(consumer IN ITEMS config_c config_snapshot)
  if(consumer STREQUAL "config_c")
    set(source config_harness.c)
  else()
    set(source config_snapshot.cpp)
  endif()
  add_executable(${consumer} "${source}" config_observer.cpp
    "${PROJECT_SOURCE_DIR}/tests/platform/network_guard.cpp")
  set_target_properties(${consumer} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  wgc_configure_cpp_target(${consumer} TEST)
  target_compile_options(${consumer} PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  target_include_directories(${consumer} PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src")
  target_link_libraries(${consumer} PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
  add_dependencies(${consumer} wireguard-client)
  foreach(api IN ITEMS socket socketpair connect bind listen accept accept4
      send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
      gethostbyname gethostbyname2 syscall _Znwm wgc_private_sodium_memzero
      wgc_private_sodium_init wgc_private_randombytes_stir wgc_private_randombytes_buf)
    target_link_options(${consumer} PRIVATE "LINKER:--wrap=${api}")
  endforeach()
endforeach()
wgc_register_files(TEST "${CMAKE_CURRENT_SOURCE_DIR}/config_fixture.h" "${CMAKE_CURRENT_SOURCE_DIR}/config_control.h")
add_test(NAME contract-config-c COMMAND config_c)
add_test(NAME contract-config-c-allocation COMMAND config_c allocation)
add_test(NAME contract-config-host-guard COMMAND config_c guard)
foreach(case IN ITEMS ownership allocation replacement)
  add_test(NAME contract-config-${case} COMMAND config_snapshot "${case}")
endforeach()
add_executable(config_parity config_parity.cpp)
wgc_configure_cpp_target(config_parity TEST)
target_include_directories(config_parity PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src"
  "${WGC_BUNDLE_DIR}" "${WGC_SODIUM_PREFIX}/include")
target_link_libraries(config_parity PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(config_parity wireguard-client)
add_test(NAME contract-config-backend-parity COMMAND config_parity)
add_test(NAME contract-config-imports COMMAND "${CMAKE_COMMAND}"
  "-DNM=${CMAKE_NM}" "-DOBJECTS=$<TARGET_OBJECTS:wgc_config>;$<TARGET_OBJECTS:wgc_config_backend>"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckConfigImports.cmake")
set_tests_properties(contract-config-c contract-config-c-allocation contract-config-host-guard contract-config-ownership
  contract-config-allocation contract-config-replacement contract-config-backend-parity
  contract-config-imports PROPERTIES LABELS contract TIMEOUT 20)
add_test(NAME contract-sanitizer-closure COMMAND "${CMAKE_COMMAND}"
  "-DNM=${CMAKE_NM}" "-DARCHIVE=${WGC_ARCHIVE_PATH}"
  "-DPREFIX_MAP=${WGC_BUNDLE_DIR}/symbols.map" "-DOUTPUT=${CMAKE_CURRENT_BINARY_DIR}"
  "-DEXECUTABLES=$<TARGET_FILE:api_c>;$<TARGET_FILE:config_c>"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckSanitizerClosure.cmake")
set_tests_properties(contract-sanitizer-closure PROPERTIES LABELS contract TIMEOUT 40)
