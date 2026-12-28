# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

execute_process(COMMAND "${NM}" -u "${ARCHIVE}"
  RESULT_VARIABLE result OUTPUT_VARIABLE imports ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "nm failed: ${errors}")
endif()
if(imports MATCHES "[ \t]U[ \t]+(socket|socketpair|connect|bind|listen|accept|accept4|send|sendto|sendmsg|sendmmsg|recv|recvfrom|recvmsg|recvmmsg|getaddrinfo|gethostbyname|gethostbyname2|syscall)(@[^\n]*)?([\r\n]|$)")
  message(FATAL_ERROR "Test backend imports direct networking or syscall")
endif()
message(STATUS "Test backend: zero direct network or syscall imports")
