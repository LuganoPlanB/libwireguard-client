# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
file(MAKE_DIRECTORY "${OUTPUT}")
# A relocatable ELF object absorbs every sodium member, never a nested archive.
# ld resolves local-name collisions before the bundle is inserted into ar.
execute_process(COMMAND "${LD}" -r -o "${OUTPUT}/vendor.raw.o" ${OBJECTS}
  --whole-archive "${SODIUM}" --no-whole-archive
  RESULT_VARIABLE result OUTPUT_VARIABLE out ERROR_VARIABLE error)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Vendor relocatable link failed: ${out}${error}")
endif()
execute_process(COMMAND "${NM}" --defined-only --extern-only --format=posix "${OUTPUT}/vendor.raw.o"
  RESULT_VARIABLE result OUTPUT_VARIABLE definitions ERROR_VARIABLE error)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Cannot enumerate vendor definitions: ${error}")
endif()
string(REPLACE "\n" ";" lines "${definitions}")
set(names sys_now)
foreach(line IN LISTS lines)
  if(line STREQUAL "")
    continue()
  endif()
  if(NOT line MATCHES "^([A-Za-z_][A-Za-z0-9_]*) [A-Za-z] ")
    message(FATAL_ERROR "Unsupported vendor global spelling: ${line}")
  endif()
  set(name "${CMAKE_MATCH_1}")
  if(name STREQUAL "___asan_globals_registered")
    # Clang's ELF ASan constructors share one registration guard for the entire
    # final image/asan_globals section, including first-party objects. Renaming
    # it registers that section twice. This exact common 8-byte guard is compiler
    # metadata, not a vendor global; reject an unexpected identity or ABI.
    execute_process(COMMAND "${NM}" -u "${OUTPUT}/vendor.raw.o"
      RESULT_VARIABLE instrumentation_result OUTPUT_VARIABLE instrumentation_imports)
    if(NOT line STREQUAL "___asan_globals_registered C 8 8" OR
       NOT instrumentation_result EQUAL 0 OR
       NOT instrumentation_imports MATCHES "[ \t]U[ \t]+__asan_register_elf_globals([\r\n]|$)")
      message(FATAL_ERROR "Unexpected ASan registration guard/interface: ${line}")
    endif()
    continue()
  endif()
  list(APPEND names "${name}")
endforeach()
list(REMOVE_DUPLICATES names)
list(SORT names)
set(map "")
set(header "/* Generated private vendor namespace; include before upstream headers. */\n")
foreach(name IN LISTS names)
  if(name MATCHES "^wgc_private_")
    message(FATAL_ERROR "Vendor definition already occupies reserved prefix: ${name}")
  endif()
  string(APPEND map "${name} wgc_private_${name}\n")
  string(APPEND header "#define ${name} wgc_private_${name}\n")
endforeach()
file(WRITE "${OUTPUT}/symbols.map" "${map}")
file(WRITE "${OUTPUT}/vendor_prefix.h" "${header}")
foreach(pair IN ITEMS "${OUTPUT}/vendor.raw.o|${OUTPUT}/vendor.o" "${CLOCK}|${OUTPUT}/clock.o")
  string(REPLACE "|" ";" fields "${pair}")
  list(GET fields 0 input)
  list(GET fields 1 output)
  execute_process(COMMAND "${OBJCOPY}" "--redefine-syms=${OUTPUT}/symbols.map" "${input}" "${output}"
    RESULT_VARIABLE result OUTPUT_VARIABLE out ERROR_VARIABLE error)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "Private vendor rename failed: ${out}${error}")
  endif()
endforeach()
list(LENGTH names count)
message(STATUS "Prefixed ${count} vendor/hook globals; system undefined symbols preserved")
