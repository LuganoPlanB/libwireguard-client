# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
foreach(object IN LISTS OBJECTS)
  execute_process(COMMAND "${NM}" -u "${object}"
    RESULT_VARIABLE result OUTPUT_VARIABLE imports ERROR_VARIABLE errors)
  if(NOT result EQUAL 0 OR imports MATCHES "(sodium_init|randombytes|socket|connect|getaddrinfo|syscall|clock_gettime|pthread_)")
    message(FATAL_ERROR "Config imports initialization/entropy/native networking or cannot be inspected: ${object}: ${errors}")
  endif()
endforeach()
message(STATUS "Config core and backend do not import initialization, entropy, time or host networking")
