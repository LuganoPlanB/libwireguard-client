# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
include("${MANIFEST}")
# Detection uses a directory walk; build inputs still come only from explicit
# source lists. Headers are included so a new private interface cannot hide.
foreach(root IN LISTS WGC_ROOTS)
  file(GLOB_RECURSE actual LIST_DIRECTORIES FALSE "${root}/*.c" "${root}/*.cc"
    "${root}/*.cpp" "${root}/*.cxx" "${root}/*.h" "${root}/*.hpp")
  foreach(path IN LISTS actual)
    if(NOT path IN_LIST WGC_REGISTERED_FILES)
      message(FATAL_ERROR "Unregistered source: ${path}")
    endif()
  endforeach()
endforeach()

set(standard_headers algorithm array atomic barrier bit bitset cassert cctype cerrno
  charconv chrono climits cmath compare concepts condition_variable coroutine
  cstddef cstdint cstdio cstdlib cstring ctime deque exception filesystem format
  functional future initializer_list ios iostream iterator latch limits list map
  memory memory_resource mutex new numbers numeric optional ostream queue random
  ranges ratio regex semaphore set shared_mutex source_location span sstream
  stdexcept stop_token string string_view syncstream system_error thread tuple
  type_traits typeindex typeinfo unordered_map unordered_set utility variant vector
  version stddef.h stdint.h)
set(os_headers "^(sys/|arpa/|netinet/|net/|linux/|mach/|winsock|ws2|windows|winbase|winnt|pthread|unistd|fcntl|poll|netdb|resolv|ifaddrs|semaphore\\.h|signal\\.h|time\\.h)")
foreach(path IN LISTS WGC_COMMON_FILES WGC_ADAPTER_FILES)
  file(READ "${path}" text)
  string(REGEX REPLACE "/\\*([^*]|\\*+[^*/])*\\*+/" "" text "${text}")
  string(REGEX REPLACE "//[^\n]*" "" text "${text}")
  # A split directive could conceal an OS include or native conditional.
  if(text MATCHES "\\\\[\r]?\n")
    message(FATAL_ERROR "Split preprocessor/source line is forbidden in portable code: ${path}")
  endif()
  if(text MATCHES "(^|\n)[ \t]*#[ \t]*(if|ifdef|ifndef|elif)[^\n]*(__linux__|__unix__|__APPLE__|__ANDROID__|__MACH__|_WIN32|_WIN64|WIN32|WIN64|WINAPI|_MSC_VER|__GNUC__|__clang__|__FreeBSD__|__NetBSD__|__OpenBSD__|__sun|TARGET_OS_|__x86_64__|__aarch64__|__BYTE_ORDER__)")
    message(FATAL_ERROR "Native conditional in portable code: ${path}")
  endif()
  if(text MATCHES "(^|[^a-zA-Z0-9_])(sockaddr|sockaddr_in|sockaddr_in6|socklen_t|pthread_t|pthread_mutex_t|pthread_cond_t|HANDLE|SOCKET|OVERLAPPED)([^a-zA-Z0-9_]|$)")
    message(FATAL_ERROR "Native type in portable code: ${path}")
  endif()
  if(text MATCHES "(__attribute__|__declspec|__builtin_|(^|[^a-zA-Z_])asm[ \t]*\\()")
    message(FATAL_ERROR "Compiler extension in portable code: ${path}")
  endif()
  string(REGEX MATCHALL "(^|\n)[ \t]*#[ \t]*include[^\n]*" includes "${text}")
  foreach(line IN LISTS includes)
    string(REGEX REPLACE "^[ \r\n\t]*#[ \t]*include[ \t]*" "" argument "${line}")
    if(NOT argument MATCHES "^[<\"][^>\"]+[>\"][ \t\r]*$")
      message(FATAL_ERROR "Nonliteral include in portable code: ${path}: ${line}")
    endif()
    string(REGEX REPLACE "^[<\"]([^>\"]+)[>\"][ \t\r]*$" "\\1" header "${argument}")
    string(STRIP "${header}" header)
    string(TOLOWER "${header}" lower)
    if(lower MATCHES "${os_headers}")
      message(FATAL_ERROR "Native include in portable code: ${path}: ${header}")
    endif()
    if(path IN_LIST WGC_COMMON_FILES)
      if(argument MATCHES "^<")
        if(NOT header IN_LIST standard_headers)
          message(FATAL_ERROR "Nonstandard/vendor include in common code: ${path}: ${header}")
        endif()
      else()
        get_filename_component(parent "${path}" DIRECTORY)
        get_filename_component(dependency "${header}" ABSOLUTE BASE_DIR "${parent}")
        if(NOT dependency IN_LIST WGC_COMMON_FILES)
          foreach(root IN LISTS WGC_ROOTS)
            get_filename_component(candidate "${header}" ABSOLUTE BASE_DIR "${root}")
            if(candidate IN_LIST WGC_COMMON_FILES)
              set(dependency "${candidate}")
            endif()
          endforeach()
        endif()
        if(NOT dependency IN_LIST WGC_COMMON_FILES)
          message(FATAL_ERROR "Non-common include in common code: ${path}: ${header}")
        endif()
      endif()
    endif()
  endforeach()
endforeach()
message(STATUS "Explicit source registration and portable include/conditional checks passed")
