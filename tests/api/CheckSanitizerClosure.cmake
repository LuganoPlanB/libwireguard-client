# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
file(READ "${PREFIX_MAP}" mapping)
if(mapping MATCHES "(^|\n)___asan_globals_registered ")
  message(FATAL_ERROR "Per-image ASan registration guard was privatized")
endif()
execute_process(COMMAND "${NM}" -g "${ARCHIVE}"
  RESULT_VARIABLE result OUTPUT_VARIABLE archive_symbols ERROR_VARIABLE errors)
if(NOT result EQUAL 0 OR archive_symbols MATCHES "wgc_private____asan_globals_registered")
  message(FATAL_ERROR "Invalid sanitizer runtime metadata in archive: ${errors}")
endif()
if(archive_symbols MATCHES "[ \t]U[ \t]+__asan_register_elf_globals")
  if(NOT archive_symbols MATCHES "[ \t]C[ \t]+___asan_globals_registered")
    message(FATAL_ERROR "ELF ASan archive has no shared registration guard")
  endif()
  foreach(executable IN LISTS EXECUTABLES)
    execute_process(COMMAND "${NM}" -g --defined-only --format=posix "${executable}"
      RESULT_VARIABLE result OUTPUT_VARIABLE definitions ERROR_VARIABLE errors)
    string(REGEX MATCHALL "(^|\n)___asan_globals_registered [A-Za-z] " guards "${definitions}")
    list(LENGTH guards count)
    if(NOT result EQUAL 0 OR NOT count EQUAL 1 OR
       definitions MATCHES "wgc_private____asan_globals_registered")
      message(FATAL_ERROR "Expected one shared ASan guard in ${executable}: ${errors}")
    endif()
    get_filename_component(name "${executable}" NAME)
    execute_process(COMMAND "${executable}" RESULT_VARIABLE result TIMEOUT 15
      OUTPUT_FILE "${OUTPUT}/${name}-asan-closure.log" ERROR_FILE "${OUTPUT}/${name}-asan-closure-error.log")
    if(NOT result EQUAL 0)
      message(FATAL_ERROR "Sanitized closure startup/runtime failed (${result}): ${executable}; see ${OUTPUT}/${name}-asan-closure*.log")
    endif()
  endforeach()
  message(STATUS "Instrumented vendor closure shares one compiler guard; real C entry/validation runs pass with sanitizer checks enabled")
else()
  message(STATUS "Ordinary archive has no ELF ASan per-image guard to privatize")
endif()
