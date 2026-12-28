# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
set(imports "")
foreach(object IN LISTS OBJECTS)
  execute_process(COMMAND "${NM}" -u "${object}"
    RESULT_VARIABLE result OUTPUT_VARIABLE current ERROR_VARIABLE errors)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "Cannot inspect Linux transport object: ${object}: ${errors}")
  endif()
  string(APPEND imports "${current}\n")
endforeach()
foreach(required IN ITEMS socket bind connect setsockopt getsockname send recvmsg poll)
  if(NOT imports MATCHES "[ \t]U[ \t]+${required}(@[^\n ]*)?([\r\n]|$)")
    message(FATAL_ERROR "Expected connected UDP service missing: ${required}")
  endif()
endforeach()
if(imports MATCHES "[ \t]U[ \t]+(socketpair|listen|accept|accept4|sendto|sendmsg|sendmmsg|recv|recvfrom|recvmmsg|getaddrinfo|getnameinfo|gethostby[a-z0-9_]*|res_[a-z0-9_]*|syscall)(@[^\n ]*)?([\r\n]|$)")
  message(FATAL_ERROR "Unexpected host transport or resolver in Linux backend: ${imports}")
endif()
# The engine glue must reach the backend through its private value interface.
set(OBJECTS "${BIND_OBJECTS}")
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/checks/CheckImports.cmake")
message(STATUS "Connected UDP imports present; alternate transport/resolver imports absent; bind glue has no native imports")
