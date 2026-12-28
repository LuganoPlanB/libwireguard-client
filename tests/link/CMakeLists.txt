# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(dependency_smoke dependency_smoke.c dependency_smoke.cpp)
set_target_properties(dependency_smoke PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
wgc_configure_cpp_target(dependency_smoke TEST)
target_compile_definitions(dependency_smoke PRIVATE _POSIX_C_SOURCE=200809L)
target_compile_options(dependency_smoke PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
target_include_directories(dependency_smoke PRIVATE "${nt}/include"
  "${lw}/src/include" "${PROJECT_SOURCE_DIR}/cmake/ports/lwip" "${WGC_SODIUM_PREFIX}/include"
  "${PROJECT_SOURCE_DIR}/src")
target_link_libraries(dependency_smoke PRIVATE wgc_noisetun wgc_lwip wgc_lwip_clock wgc_linux wgc_sodium Threads::Threads)
target_link_options(dependency_smoke PRIVATE "LINKER:--wrap=clock_gettime")
add_test(NAME static-core-dependency-smoke COMMAND dependency_smoke)
add_test(NAME static-core-sodium-upstream COMMAND "${CMAKE_COMMAND}"
  "-DMAKE=${WGC_MAKE}" "-DBUILD=${WGC_SODIUM_BUILD}"
  "-DLAUNCHER=${CMAKE_C_COMPILER_LAUNCHER}" -DCHECK=ON -P "${PROJECT_SOURCE_DIR}/cmake/BuildSodium.cmake")
set_tests_properties(static-core-dependency-smoke PROPERTIES LABELS static-core TIMEOUT 20)
set_tests_properties(static-core-sodium-upstream PROPERTIES LABELS static-core RUN_SERIAL TRUE TIMEOUT 180)
foreach(dependency IN ITEMS noisetun lwip libsodium)
  foreach(fault IN ITEMS missing corrupt)
    add_test(NAME static-core-input-${dependency}-${fault} COMMAND "${CMAKE_COMMAND}"
      "-DINPUTS=${WGC_INPUT_DIR}" "-DROOT=${PROJECT_SOURCE_DIR}"
      "-DSCRATCH=${CMAKE_CURRENT_BINARY_DIR}" "-DDEPENDENCY=${dependency}" "-DFAULT=${fault}"
      -P "${CMAKE_CURRENT_SOURCE_DIR}/RejectInput.cmake")
    set_tests_properties(static-core-input-${dependency}-${fault} PROPERTIES LABELS static-core TIMEOUT 20)
  endforeach()
endforeach()
foreach(consumer IN ITEMS consumer_c consumer_cpp collision)
  if(consumer STREQUAL "consumer_cpp")
    add_executable(${consumer} "${consumer}.cpp")
  else()
    add_executable(${consumer} "${consumer}.c")
  endif()
  set_target_properties(${consumer} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES
    C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
  wgc_configure_cpp_target(${consumer} TEST)
  target_compile_options(${consumer} PRIVATE $<$<COMPILE_LANGUAGE:C>:-Wall;-Wextra;-Werror;-pedantic-errors>)
  # Explicit archive path, no target usage requirements or extra vendor archives.
  target_link_libraries(${consumer} PRIVATE "-Wl,--whole-archive" "${WGC_ARCHIVE_PATH}"
    "-Wl,--no-whole-archive" Threads::Threads)
  target_link_options(${consumer} PRIVATE "LINKER:-Map=${CMAKE_CURRENT_BINARY_DIR}/${consumer}.map")
  add_dependencies(${consumer} wireguard-client)
  add_test(NAME static-core-${consumer} COMMAND ${consumer})
  set_tests_properties(static-core-${consumer} PROPERTIES LABELS static-core TIMEOUT 20)
endforeach()
add_test(NAME static-core-bundle-audit COMMAND "${CMAKE_COMMAND}"
  "-DAR=${CMAKE_AR}" "-DNM=${CMAKE_NM}" "-DREADELF=${CMAKE_READELF}"
  "-DROOT=${PROJECT_SOURCE_DIR}" "-DARCHIVE=$<TARGET_FILE:wireguard-client>"
  "-DPREFIX_MAP=${WGC_BUNDLE_DIR}/symbols.map" "-DLICENSES=${WGC_LICENSE_DIR}"
  "-DEXECUTABLES=$<TARGET_FILE:consumer_c>;$<TARGET_FILE:consumer_cpp>;$<TARGET_FILE:collision>"
  "-DLINK_MAPS=${CMAKE_CURRENT_BINARY_DIR}/consumer_c.map;${CMAKE_CURRENT_BINARY_DIR}/consumer_cpp.map;${CMAKE_CURRENT_BINARY_DIR}/collision.map"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckBundle.cmake")
set_tests_properties(static-core-bundle-audit PROPERTIES LABELS static-core TIMEOUT 60)
add_test(NAME static-core-object-selection COMMAND "${CMAKE_COMMAND}"
  "-DNM=${CMAKE_NM}" "-DREADELF=${CMAKE_READELF}" "-DEXECUTABLE=$<TARGET_FILE:dependency_smoke>"
  "-DENGINE=$<TARGET_OBJECTS:wgc_noisetun>" "-DLWIP=$<TARGET_OBJECTS:wgc_lwip>"
  -P "${CMAKE_CURRENT_SOURCE_DIR}/CheckSelection.cmake")
set_tests_properties(static-core-object-selection PROPERTIES LABELS static-core TIMEOUT 15)
foreach(case IN ITEMS unowned wrong-owner root-symlink marker-symlink nested-inputs nested-archive nested-input-alias)
  add_test(NAME static-core-safe-configure-${case} COMMAND "${CMAKE_COMMAND}"
    "-DROOT=${PROJECT_SOURCE_DIR}" "-DINPUTS=${WGC_INPUT_DIR}"
    "-DSCRATCH=${CMAKE_CURRENT_BINARY_DIR}" "-DCASE=${case}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/SafeConfigure.cmake")
  set_tests_properties(static-core-safe-configure-${case} PROPERTIES LABELS static-core TIMEOUT 30)
endforeach()
