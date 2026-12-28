# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
execute_process(COMMAND "${AR}" t "${ARCHIVE}" RESULT_VARIABLE result OUTPUT_VARIABLE objects ERROR_VARIABLE errors)
if(NOT result EQUAL 0 OR objects STREQUAL "")
  message(FATAL_ERROR "Cannot inspect production archive objects: ${ARCHIVE}: ${errors}")
endif()
execute_process(COMMAND "${NM}" -C "${ARCHIVE}" RESULT_VARIABLE result OUTPUT_VARIABLE symbols ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Cannot inspect production archive symbols: ${ARCHIVE}: ${errors}")
endif()
if(objects MATCHES "(fake_runtime|fake_contract|network_guard|shared_contract|test_leak)" OR
   symbols MATCHES "(wgc::test::|__wrap_(socket|send|recv|syscall))")
  message(FATAL_ERROR "Forbidden test artifact in production archive: ${ARCHIVE}")
endif()
message(STATUS "Production archive contains no known fake backend, test controls or network wrappers")
