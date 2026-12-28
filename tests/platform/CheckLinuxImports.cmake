# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

execute_process(COMMAND "${NM}" -u "${EXECUTABLE}" RESULT_VARIABLE result OUTPUT_VARIABLE imports ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "nm failed: ${errors}")
endif()
if(imports MATCHES "[ \t](socket|connect|bind|sendto|sendmsg|recvfrom|getaddrinfo|signal|sigaction)(@|[\r\n])")
  message(FATAL_ERROR "Runtime primitive probe imports networking or signal modification: ${imports}")
endif()
execute_process(COMMAND "${NM}" -u "${OBJECT}" RESULT_VARIABLE result OUTPUT_VARIABLE object_imports ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "Backend object nm failed: ${errors}")
endif()
if(object_imports MATCHES "[ \t](socket|connect|bind|sendto|sendmsg|recvfrom|getaddrinfo|signal|sigaction)(@|[\r\n])")
  message(FATAL_ERROR "Runtime backend object imports networking or signal modification: ${object_imports}")
endif()
foreach(symbol IN ITEMS pthread_create pthread_join pthread_mutex_lock clock_gettime eventfd poll)
  # Sanitizers can resolve these to executable-local interceptors. Audit the
  # actual backend object's imports, before executable interposition.
  if(NOT object_imports MATCHES "${symbol}(@|[\r\n])")
    message(FATAL_ERROR "Expected Linux primitive missing: ${symbol}")
  endif()
endforeach()
execute_process(COMMAND "${READELF}" -d "${EXECUTABLE}" RESULT_VARIABLE result OUTPUT_VARIABLE dynamic ERROR_VARIABLE errors)
if(NOT result EQUAL 0)
  message(FATAL_ERROR "readelf failed: ${errors}")
endif()
string(REGEX MATCHALL "Shared library: \\[[^]]+\\]" libraries "${dynamic}")
foreach(library IN LISTS libraries)
  if(NOT library MATCHES "\\[(libstdc\\+\\+\\.so\\.6|libgcc_s\\.so\\.1|libc\\.so\\.6|libm\\.so\\.6|libpthread\\.so\\.0|librt\\.so\\.1)\\]")
    # Clang's test-only static ASan runtime links glibc's resolver library.
    # Require instrumentation in the backend object itself before allowing it;
    # ordinary runtime probes retain the narrower production dependency set.
    if(NOT (object_imports MATCHES "[ \t]__asan_init([\r\n]|$)" AND library MATCHES "\\[libresolv\\.so\\.2\\]"))
      message(FATAL_ERROR "Undocumented runtime dependency: ${library}")
    endif()
  endif()
endforeach()
message(STATUS "Linux primitive probe uses documented C/C++ system runtimes only: ${libraries}")
