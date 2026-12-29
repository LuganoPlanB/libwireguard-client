# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

# The audited flattened archive is an IMPORTED target and cannot be exported
# with install(TARGETS). Emit the same public package name without exposing its
# producer graph, vendor paths or private object libraries.
if(NOT CMAKE_BUILD_TYPE MATCHES "^(Debug|Release)$" OR CMAKE_CONFIGURATION_TYPES)
  message(FATAL_ERROR "WGC_SDK: use separate single-configuration Debug and Release builds")
endif()
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
  set(WGC_INSTALL_CRT MultiThreadedDebug)
else()
  set(WGC_INSTALL_CRT MultiThreaded)
endif()
set(wgc_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/WireGuardClient")
install(FILES "${WGC_ARCHIVE_PATH}" DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(FILES "${PROJECT_SOURCE_DIR}/include/wireguard_client.h" DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
configure_package_config_file("${CMAKE_CURRENT_LIST_DIR}/WireGuardClientConfig.cmake.in"
  "${PROJECT_BINARY_DIR}/WireGuardClientConfig.cmake" INSTALL_DESTINATION "${wgc_package_dir}"
  PATH_VARS CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_INCLUDEDIR)
write_basic_package_version_file("${PROJECT_BINARY_DIR}/WireGuardClientConfigVersion.cmake"
  VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMajorVersion)
install(FILES "${PROJECT_BINARY_DIR}/WireGuardClientConfig.cmake"
  "${PROJECT_BINARY_DIR}/WireGuardClientConfigVersion.cmake" DESTINATION "${wgc_package_dir}")

# Package an explicit file inventory from the producer checkout, including
# pending edits. A release must supply this inventory; the host obtains it from
# Git's tracked paths plus individually reviewed new deliverables. Never walk
# the checkout and accidentally redistribute credentials, build trees or .git.
if(NOT WGC_SOURCE_MANIFEST)
  return()
endif()
# install(FILES) serializes these paths into generated CMake code. Native
# backslashes such as C:\Users would otherwise become invalid escape tokens.
file(TO_CMAKE_PATH "${WGC_SOURCE_MANIFEST}" source_manifest)
file(TO_CMAKE_PATH "${WGC_INPUT_DIR}" input_directory)
if(NOT EXISTS "${source_manifest}" OR IS_SYMLINK "${source_manifest}")
  message(FATAL_ERROR "WGC_SDK: WGC_SOURCE_MANIFEST must list the matching source files")
endif()
file(STRINGS "${source_manifest}" source_files)
if(NOT source_files)
  message(FATAL_ERROR "WGC_SDK: empty source inventory")
endif()
get_filename_component(source_root "${PROJECT_SOURCE_DIR}" REALPATH)
foreach(path IN LISTS source_files)
  string(TOLOWER "${path}" lower_path)
  if(IS_ABSOLUTE "${path}" OR path MATCHES "(^|/)(\\.\\.?|\\.git|\\.gestalt|inputs|build)(/|$)"
      OR path MATCHES "[\\\\:;\r\n]" OR NOT EXISTS "${PROJECT_SOURCE_DIR}/${path}"
      OR IS_DIRECTORY "${PROJECT_SOURCE_DIR}/${path}"
      OR lower_path MATCHES "(^|/)(\\.env[^/]*|id_rsa|id_ed25519|credentials?|\\.aws|\\.ssh)(/|$)|\\.(pem|pfx|p12|key)$")
    message(FATAL_ERROR "WGC_SDK: invalid source inventory path: ${path}")
  endif()
  # Resolve containment before install follows any parent directory link.
  get_filename_component(resolved "${PROJECT_SOURCE_DIR}/${path}" REALPATH)
  cmake_path(IS_PREFIX source_root "${resolved}" NORMALIZE contained)
  if(NOT contained)
    message(FATAL_ERROR "WGC_SDK: source escapes producer checkout: ${path}")
  endif()
  set(component "${PROJECT_SOURCE_DIR}/${path}")
  while(NOT component STREQUAL PROJECT_SOURCE_DIR)
    if(IS_SYMLINK "${component}")
      message(FATAL_ERROR "WGC_SDK: source inventory links are forbidden: ${path}")
    endif()
    get_filename_component(component "${component}" DIRECTORY)
  endwhile()
  get_filename_component(directory "${path}" DIRECTORY)
  install(FILES "${PROJECT_SOURCE_DIR}/${path}" DESTINATION "source/${directory}")
endforeach()
foreach(required IN ITEMS CMakeLists.txt LICENSE deps.lock include/wireguard_client.h
    cmake/windows/Install.cmake cmake/windows/WireGuardClientConfig.cmake.in)
  if(NOT required IN_LIST source_files)
    message(FATAL_ERROR "WGC_SDK: incomplete source inventory: ${required}")
  endif()
endforeach()
file(READ "${PROJECT_SOURCE_DIR}/deps.lock" input_lock)
foreach(index RANGE 0 2)
  string(JSON archive GET "${input_lock}" dependencies ${index} archive)
  # VerifyInputs already checked the complete bytes before extraction.
  install(FILES "${input_directory}/${archive}" DESTINATION source/inputs)
endforeach()
install(FILES "${source_manifest}" DESTINATION source RENAME source-files.txt)
