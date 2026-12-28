# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
# Preserve the compiler AND language selected by upstream configure. GNU Make's
# target-specific override adds the launcher to compile rules only, never links.
file(STRINGS "${BUILD}/src/libsodium/Makefile" compiler REGEX "^CC = ")
list(LENGTH compiler count)
if(NOT count EQUAL 1)
  message(FATAL_ERROR "Cannot identify upstream configured sodium compiler")
endif()
string(REGEX REPLACE "^CC = " "" compiler "${compiler}")
set(arguments -j4 V=1)
if(LAUNCHER)
  string(JOIN " " launcher ${LAUNCHER})
  list(APPEND arguments "--eval=%.lo: CC := ${launcher} ${compiler}"
    "--eval=%.o: CC := ${launcher} ${compiler}")
endif()
if(CHECK)
  list(APPEND arguments check)
endif()
execute_process(COMMAND "${MAKE}" ${arguments} WORKING_DIRECTORY "${BUILD}" RESULT_VARIABLE result)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Upstream sodium build/check failed: ${result}")
endif()
