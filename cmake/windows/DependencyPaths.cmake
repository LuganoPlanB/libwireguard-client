# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
include_guard(GLOBAL)

# Windows lookup can resolve different spellings to the same directory. Check
# both lexical and resolved paths without case before the shared owner helper
# removes any tree. Keep this platform rule out of Linux path comparisons.
function(wgc_windows_guard_dependency_inputs root input_dir)
  get_filename_component(absolute_root "${root}" ABSOLUTE)
  file(REAL_PATH "${root}" real_root)
  get_filename_component(absolute_input "${input_dir}" ABSOLUTE)
  file(REAL_PATH "${input_dir}" real_input)
  set(input_paths "${absolute_input}" "${real_input}")
  file(READ "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../deps.lock" lock)
  string(JSON count LENGTH "${lock}" dependencies)
  math(EXPR last "${count} - 1")
  foreach(index RANGE 0 ${last})
    string(JSON archive GET "${lock}" dependencies ${index} archive)
    file(REAL_PATH "${input_dir}/${archive}" real_archive)
    list(APPEND input_paths "${real_archive}")
  endforeach()
  foreach(path IN LISTS input_paths)
    file(TO_CMAKE_PATH "${path}" normalized_path)
    string(TOLOWER "${normalized_path}" normalized_path)
    foreach(root_path IN ITEMS "${absolute_root}" "${real_root}")
      file(TO_CMAKE_PATH "${root_path}" normalized_root)
      string(TOLOWER "${normalized_root}" normalized_root)
      string(FIND "${normalized_path}/" "${normalized_root}/" prefix)
      if(prefix EQUAL 0)
        message(FATAL_ERROR "WGC_WINDOWS_INPUT_CONTAINMENT: inputs inside replacement tree: ${path}")
      endif()
    endforeach()
  endforeach()
endfunction()
