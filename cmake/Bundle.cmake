# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
if(WIN32)
  set(WGC_BUNDLE_DIR "${WGC_DEP_ROOT}/bundle")
  file(MAKE_DIRECTORY "${WGC_BUNDLE_DIR}")
  # Windows maps COFF labels after compilation, leaving upstream declarations intact.
  file(WRITE "${WGC_BUNDLE_DIR}/vendor_prefix.h" "/* COFF namespace applied after compilation. */\n")
  set(WGC_CLIENT_TARGET wgc_client_objects)
  add_library(${WGC_CLIENT_TARGET} STATIC)
  set_target_properties(${WGC_CLIENT_TARGET} PROPERTIES LINKER_LANGUAGE CXX)
  target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE ${WGC_BACKEND_TARGET})
  set(WGC_ARCHIVE_PATH "${CMAKE_CURRENT_BINARY_DIR}/wireguard-client.lib")
  wgc_require_production_backend(${WGC_CLIENT_TARGET})
else()

# GNU ELF tools are part of this phase's native Linux toolchain. Other object
# formats require a separately verified implementation, never an ar-of-archives.
foreach(tool IN ITEMS CMAKE_LINKER CMAKE_NM CMAKE_OBJCOPY)
  if(NOT EXISTS "${${tool}}")
    message(FATAL_ERROR "Static bundle requires ${tool}")
  endif()
endforeach()
set(WGC_BUNDLE_DIR "${WGC_DEP_ROOT}/bundle")
set(WGC_VENDOR_OBJECT "${WGC_BUNDLE_DIR}/vendor.o")
set(WGC_CLOCK_OBJECT "${WGC_BUNDLE_DIR}/clock.o")
add_custom_command(OUTPUT "${WGC_VENDOR_OBJECT}" "${WGC_CLOCK_OBJECT}"
    "${WGC_BUNDLE_DIR}/symbols.map" "${WGC_BUNDLE_DIR}/vendor_prefix.h"
  COMMAND "${CMAKE_COMMAND}" "-DLD=${CMAKE_LINKER}" "-DNM=${CMAKE_NM}"
    "-DOBJCOPY=${CMAKE_OBJCOPY}" "-DOUTPUT=${WGC_BUNDLE_DIR}"
    "-DOBJECTS=$<TARGET_OBJECTS:wgc_noisetun>;$<TARGET_OBJECTS:wgc_lwip>"
    "-DCLOCK=$<TARGET_OBJECTS:wgc_lwip_clock>"
    "-DSODIUM=${WGC_SODIUM_PREFIX}/lib/libsodium.a"
    -P "${CMAKE_CURRENT_LIST_DIR}/AssembleVendor.cmake"
  DEPENDS wgc_noisetun wgc_lwip wgc_lwip_clock wgc_sodium_build
    $<TARGET_OBJECTS:wgc_noisetun> $<TARGET_OBJECTS:wgc_lwip> $<TARGET_OBJECTS:wgc_lwip_clock>
    "${WGC_SODIUM_PREFIX}/lib/libsodium.a" "${CMAKE_CURRENT_LIST_DIR}/AssembleVendor.cmake"
  VERBATIM)
set_source_files_properties("${WGC_VENDOR_OBJECT}" "${WGC_CLOCK_OBJECT}"
  PROPERTIES GENERATED TRUE EXTERNAL_OBJECT TRUE)
add_library(wireguard-client STATIC "${WGC_VENDOR_OBJECT}" "${WGC_CLOCK_OBJECT}")
set(WGC_CLIENT_TARGET wireguard-client)
set_target_properties(wireguard-client PROPERTIES LINKER_LANGUAGE CXX
  ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
set(WGC_ARCHIVE_PATH "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}wireguard-client${CMAKE_STATIC_LIBRARY_SUFFIX}")
target_link_libraries(wireguard-client PRIVATE wgc_linux Threads::Threads)
wgc_require_production_backend(wireguard-client)
wgc_add_production_archive_check(static-core wireguard-client)
endif()

# Redistributed source/license material stays bound to the verified extracts.
set(WGC_LICENSE_DIR "${WGC_DEP_ROOT}/licenses")
file(MAKE_DIRECTORY "${WGC_LICENSE_DIR}")
foreach(pair IN ITEMS "${nt}/LICENSE|noisetun.LICENSE" "${nt}/NOTICE|noisetun.NOTICE"
    "${lw}/COPYING|lwip.COPYING" "${WGC_DEP_ROOT}/source/libsodium-1.0.23/LICENSE|libsodium.LICENSE"
    "${WGC_DEP_ROOT}/source/libsodium-1.0.23/AUTHORS|libsodium.AUTHORS")
  string(REPLACE "|" ";" fields "${pair}")
  list(GET fields 0 source)
  list(GET fields 1 name)
  configure_file("${source}" "${WGC_LICENSE_DIR}/${name}" COPYONLY)
endforeach()
configure_file("${CMAKE_CURRENT_SOURCE_DIR}/deps.lock" "${WGC_LICENSE_DIR}/deps.lock" COPYONLY)
