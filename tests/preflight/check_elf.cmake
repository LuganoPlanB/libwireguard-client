# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

execute_process(COMMAND "${READELF}" -d "${EXECUTABLE}"
  RESULT_VARIABLE status OUTPUT_VARIABLE dynamic ERROR_VARIABLE error)
if(NOT status EQUAL 0)
  message(FATAL_ERROR "readelf failed (${status}): ${error}")
endif()
string(REGEX MATCHALL "Shared library: \\[[^]]+\\]" imports "${dynamic}")
if(NOT imports)
  message(FATAL_ERROR "Expected dynamic system runtime imports")
endif()
foreach(entry IN LISTS imports)
  if(NOT entry MATCHES "Shared library: \\[(libstdc\\+\\+\\.so\\.6|libgcc_s\\.so\\.1|libc\\.so\\.6|libm\\.so\\.6|libpthread\\.so\\.0|libdl\\.so\\.2|librt\\.so\\.1)\\]")
    message(FATAL_ERROR "Unexpected dynamic import: ${entry}")
  endif()
endforeach()
message(STATUS "System imports only: ${imports}")
