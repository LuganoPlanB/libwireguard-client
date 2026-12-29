# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
include_guard(GLOBAL)

# The namespace and its consumers have already been compiled and byte-audited.
# Flatten their individual objects with the selected native librarian. Keep this
# separate from the unchanged GNU ELF bundle implementation.
function(wgc_windows_flat_archive target)
  cmake_parse_arguments(B "" "NAMESPACE;STAMP" "VENDOR_INPUTS;CONSUMER_INPUTS;DEPENDS" ${ARGN})
  if(B_UNPARSED_ARGUMENTS OR NOT B_NAMESPACE OR NOT B_STAMP OR NOT B_VENDOR_INPUTS OR NOT B_CONSUMER_INPUTS)
    message(FATAL_ERROR "WGC_COFF: incomplete flat archive inputs")
  endif()
  if(NOT MSVC OR NOT CMAKE_SYSTEM_NAME STREQUAL "Windows" OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "WGC_COFF: native MSVC x64 archive required")
  endif()
  find_program(WGC_COFF_POWERSHELL NAMES pwsh.exe REQUIRED)
  set(inputs "{\"vendors\":[],\"consumers\":[]}")
  foreach(kind IN ITEMS VENDOR CONSUMER)
    if(kind STREQUAL VENDOR)
      set(key vendors)
    else()
      set(key consumers)
    endif()
    set(index 0)
    foreach(path IN LISTS B_${kind}_INPUTS)
      string(JSON inputs SET "${inputs}" "${key}" ${index} "\"${path}\"")
      math(EXPR index "${index}+1")
    endforeach()
  endforeach()
  set(input_file "${CMAKE_CURRENT_BINARY_DIR}/${target}.inputs.json")
  file(GENERATE OUTPUT "${input_file}" CONTENT "${inputs}\n")
  set(library "${CMAKE_CURRENT_BINARY_DIR}/${target}.lib")
  add_custom_command(OUTPUT "${library}" "${library}.inventory.json"
    COMMAND "${WGC_COFF_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
      -File "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/Bundle-Coff.ps1"
      -InputsFile "${input_file}" -NamespaceDirectory "${B_NAMESPACE}"
      -Library "${library}" -Librarian "${CMAKE_AR}"
    DEPENDS ${B_DEPENDS} "${B_STAMP}" "${input_file}" ${B_VENDOR_INPUTS} ${B_CONSUMER_INPUTS}
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/Bundle-Coff.ps1"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/Assemble-Coff.ps1"
      "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/CoffNamespace.cs"
    VERBATIM)
  add_custom_target(${target}_build DEPENDS "${library}" "${library}.inventory.json")
  add_library(${target} STATIC IMPORTED GLOBAL)
  # Windows system libraries remain necessary with static CRT. No separate
  # engine, stack, sodium, test archive or vendor search path reaches consumers.
  set_target_properties(${target} PROPERTIES IMPORTED_LOCATION "${library}"
    INTERFACE_LINK_LIBRARIES "ws2_32;synchronization;advapi32;uuid")
  add_dependencies(${target} ${target}_build)
endfunction()
