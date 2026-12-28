# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

include_guard(GLOBAL)

function(wgc_prepare_dependency_root root input_dir)
  # Resolve aliases before comparing containment. The root itself may not be a
  # symlink, even when its destination claims ownership of this build.
  if(IS_SYMLINK "${root}")
    message(FATAL_ERROR "Refusing dependency root symlink: ${root}")
  endif()
  get_filename_component(absolute_root "${root}" ABSOLUTE)
  get_filename_component(absolute_input "${input_dir}" ABSOLUTE)
  file(REAL_PATH "${root}" real_root)
  file(REAL_PATH "${input_dir}" real_input)
  # Also protect the pathname itself: a link inside the tree pointing to
  # external archives would otherwise be deleted before extraction uses it.
  set(input_paths "${absolute_input}" "${real_input}")
  file(READ "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../deps.lock" lock)
  foreach(index RANGE 0 2)
    string(JSON archive GET "${lock}" dependencies ${index} archive)
    file(REAL_PATH "${input_dir}/${archive}" real_archive)
    list(APPEND input_paths "${real_archive}")
  endforeach()
  foreach(path IN LISTS input_paths)
    foreach(root_path IN ITEMS "${absolute_root}" "${real_root}")
      string(FIND "${path}/" "${root_path}/" prefix)
      if(prefix EQUAL 0)
        message(FATAL_ERROR "Refusing dependency inputs inside replacement tree: ${path}")
      endif()
    endforeach()
  endforeach()

  file(REAL_PATH "${CMAKE_CURRENT_BINARY_DIR}" real_build)
  set(marker "${root}/.wgc-owned")
  set(expected "WireGuardClient private dependencies v1\n${real_build}\n")
  if(EXISTS "${root}")
    if(NOT IS_DIRECTORY "${root}" OR NOT EXISTS "${marker}" OR
       IS_SYMLINK "${marker}" OR IS_DIRECTORY "${marker}")
      message(FATAL_ERROR "Refusing unowned dependency root: ${root}")
    endif()
    file(READ "${marker}" owner)
    if(NOT owner STREQUAL expected)
      message(FATAL_ERROR "Refusing dependency root owned by another build: ${root}")
    endif()
    file(REMOVE_RECURSE "${root}")
  endif()
  file(MAKE_DIRECTORY "${root}/source")
  file(WRITE "${marker}" "${expected}")
endfunction()
