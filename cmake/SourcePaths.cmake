# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

# Supported native GCC/Clang map both __FILE__ diagnostics and DWARF paths.
# Stable virtual roots keep debug information usable with debugger source maps.
# These options are always PRIVATE and never become SDK usage requirements.
set(WGC_FILE_PREFIX_MAPS
  "-ffile-prefix-map=${PROJECT_SOURCE_DIR}=/wireguard-client/source"
  "-ffile-prefix-map=${PROJECT_BINARY_DIR}=/wireguard-client/build")
function(wgc_map_registered_source_paths)
  if(MSVC)
    return()
  endif()
  get_property(targets GLOBAL PROPERTY WGC_COMPILE_TARGETS)
  list(REMOVE_DUPLICATES targets)
  foreach(target IN LISTS targets)
    target_compile_options(${target} PRIVATE ${WGC_FILE_PREFIX_MAPS})
  endforeach()
endfunction()

# Autoconf expands CFLAGS as compiler words; literal shell quotes would become
# part of an operand. Preserve upstream's -O2 and language selection.
set(WGC_SODIUM_CFLAGS "-O2")
foreach(option IN LISTS WGC_FILE_PREFIX_MAPS)
  string(APPEND WGC_SODIUM_CFLAGS " ${option}")
endforeach()
