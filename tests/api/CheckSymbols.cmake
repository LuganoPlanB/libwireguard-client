# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
execute_process(COMMAND "${NM}" -g --defined-only --format=posix "${ARCHIVE}"
  RESULT_VARIABLE result OUTPUT_VARIABLE definitions ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Cannot read production definitions: ${errors}")
endif()
string(REGEX MATCHALL "(^|\n)wgc_error_name T " public_definitions "${definitions}")
list(LENGTH public_definitions count)
if(NOT count EQUAL 1)
  message(FATAL_ERROR "Expected exactly one unmangled real wgc_error_name export")
endif()
if(NOT definitions MATCHES "(^|\n)wgc_config_validate T ")
  message(FATAL_ERROR "Missing real unmangled C configuration validator")
endif()
foreach(entry IN ITEMS wgc_open wgc_close wgc_release wgc_cancel wgc_status wgc_dial wgc_read wgc_write wgc_shutdown_write wgc_stream_cancel wgc_stream_release
    wgc_udp_open wgc_udp_send wgc_udp_recv wgc_udp_cancel wgc_udp_release wgc_resolve
    wgc_dial_hostname wgc_stream_server_name)
  if(NOT definitions MATCHES "(^|\n)${entry} T ")
    message(FATAL_ERROR "Missing real lifecycle export: ${entry}")
  endif()
endforeach()
if(definitions MATCHES "(^|\n)(boundary_[^ ]*|config_(observe[^ ]*|allocations|wipes[^ ]*|wipe_failures|host_[^ ]*)|simulated_vendor_callback|__wrap_[^ ]*) [A-Za-z] ")
  message(FATAL_ERROR "Test control or unimplemented public entry in production archive")
endif()
execute_process(COMMAND "${NM}" -u "${API_OBJECT}"
  RESULT_VARIABLE result OUTPUT_VARIABLE imports ERROR_VARIABLE errors)
if(NOT result EQUAL 0 OR imports MATCHES "[ \t](socket|connect|send|recv|getaddrinfo|syscall)(@[^\n ]*)?(\n|$)")
  message(FATAL_ERROR "API object has forbidden networking imports or cannot be inspected: ${errors}")
endif()
file(READ "${MAP}" map)
file(RELATIVE_PATH api_relative "${BUILD}" "${API_OBJECT}")
string(FIND "${map}" "${api_relative}" offset)
if(offset LESS 0 OR NOT map MATCHES "boundary_double\\.cpp\\.o" OR map MATCHES "api_operation\\.cpp\\.o")
  message(FATAL_ERROR "C boundary harness must link the actual production API object and only its private operation double")
endif()
message(STATUS "Real unmangled C export, private controls excluded, API imports checked, identical API object in C harness")
