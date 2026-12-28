# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
if(NOT OBJECTS)
  message(FATAL_ERROR "No common objects supplied to import check")
endif()
foreach(object IN LISTS OBJECTS)
  execute_process(COMMAND "${NM}" -u "${object}"
    RESULT_VARIABLE result OUTPUT_VARIABLE imports ERROR_VARIABLE errors)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "nm failed for ${object}: ${errors}")
  endif()
  if(imports MATCHES "[ \t]U[ \t]+(__imp_[^ \n]+|WSA[^ \n]*|GetAddrInfo[^ \n]*|CreateThread|CloseHandle|WaitFor[^ \n]*|CreateEvent[^ \n]*|SetEvent|ResetEvent|GetLastError|GetTickCount[^ \n]*|QueryPerformance[^ \n]*|[A-Za-z]*CriticalSection|pthread_[^ \n]*|clock_gettime|gettimeofday|nanosleep|usleep|sleep|eventfd|poll|ppoll|select|pselect|epoll_[^ \n]*|read|write|close|open|open64|fcntl|pipe|pipe2|dup|dup2|socket|socketpair|connect|bind|listen|accept|accept4|send|sendto|sendmsg|sendmmsg|recv|recvfrom|recvmsg|recvmmsg|getaddrinfo|gethostbyname|gethostbyname2|syscall|__errno_location)(@[^\n]*)?([\r\n]|$)")
    message(FATAL_ERROR "Forbidden native/network import in common object ${object}:\n${imports}")
  endif()
endforeach()
message(STATUS "Common objects have no forbidden native/network imports")
