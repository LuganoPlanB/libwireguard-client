# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

include_guard(GLOBAL)
include(ExternalProject)

# The caller verifies every archive before project() and before this extraction.
# This module is private to the isolated Windows dependency probes for now.
function(wgc_windows_sodium)
  if(NOT MSVC OR NOT CMAKE_C_COMPILER_ID STREQUAL "MSVC" OR
     NOT CMAKE_SYSTEM_NAME STREQUAL "Windows" OR CMAKE_CROSSCOMPILING OR
     NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR
     NOT CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
    message(FATAL_ERROR "WGC_SODIUM_TARGET: native Windows x64 MSVC required")
  endif()
  if(NOT CMAKE_BUILD_TYPE MATCHES "^(Debug|Release)$" OR NOT CMAKE_GENERATOR STREQUAL "Ninja")
    message(FATAL_ERROR "WGC_SODIUM_CONFIG: separate Ninja Debug/Release builds required")
  endif()
  if(NOT CMAKE_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreaded$<$<CONFIG:Debug>:Debug>")
    message(FATAL_ERROR "WGC_SODIUM_CRT: static CRT required")
  endif()
  find_program(WGC_MSBUILD NAMES MSBuild.exe REQUIRED)
  include("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../PrepareDependencies.cmake")
  include("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/DependencyPaths.cmake")
  set(root "${CMAKE_CURRENT_BINARY_DIR}/private-deps")
  wgc_windows_guard_dependency_inputs("${root}" "${WGC_INPUT_DIR}")
  wgc_prepare_dependency_root("${root}" "${WGC_INPUT_DIR}")
  file(READ "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../../deps.lock" lock)
  string(JSON name GET "${lock}" dependencies 2 name)
  string(JSON archive GET "${lock}" dependencies 2 archive)
  string(JSON revision GET "${lock}" dependencies 2 revision)
  if(NOT name STREQUAL "libsodium" OR NOT revision STREQUAL "1.0.23-RELEASE")
    message(FATAL_ERROR "WGC_SODIUM_PIN: review Windows project selection after pin update")
  endif()
  file(ARCHIVE_EXTRACT INPUT "${WGC_INPUT_DIR}/${archive}" DESTINATION "${root}/source")
  set(source "${root}/source/libsodium-1.0.23")
  set(prefix "${root}/sodium-install")
  file(MAKE_DIRECTORY "${prefix}/include")
  # Use the pinned upstream project and property sheets unchanged. DebugLIB and
  # ReleaseLIB select SODIUM_STATIC and /MTd or /MT, including upstream dispatch.
  set(package_arguments "")
  set(sodium_build_command "${WGC_MSBUILD}")
  if(WGC_SOURCE_MANIFEST)
    # /FC would turn relative upstream source operands into absolute __FILE__
    # assertion strings in runtime data. Control that before compilation; the
    # package mapper must never rewrite runtime bytes to remove those paths.
    set(package_targets "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/SodiumPackage.targets")
    set(package_arguments "/p:ForceImportAfterCppTargets=${package_targets}" /nodeReuse:false)
    # CVTRES records its temporary resource-object name in S_OBJNAME. Keep
    # producer-tool scratch inside the mapped build root, for this child only.
    set(tool_temp "${root}/tool-temp")
    file(MAKE_DIRECTORY "${tool_temp}")
    set(sodium_build_command "${CMAKE_COMMAND}" -E env "TEMP=${tool_temp}" "TMP=${tool_temp}" "${WGC_MSBUILD}")
  endif()
  ExternalProject_Add(wgc_sodium_build
    PREFIX "${root}/sodium-project" SOURCE_DIR "${source}"
    DOWNLOAD_COMMAND "" UPDATE_COMMAND "" PATCH_COMMAND "" CONFIGURE_COMMAND ""
    BUILD_COMMAND ${sodium_build_command} "${source}/builds/msvc/vs2026/libsodium/libsodium.vcxproj"
      /nologo /m /t:Build "/p:Configuration=${CMAKE_BUILD_TYPE}LIB" /p:Platform=x64
      "/p:OutDir=${prefix}/lib/" "/p:IntDir=${root}/sodium-objects/" /p:TargetName=libsodium ${package_arguments}
    INSTALL_COMMAND "${CMAKE_COMMAND}" -E copy_directory "${source}/src/libsodium/include" "${prefix}/include"
    BUILD_BYPRODUCTS "${prefix}/lib/libsodium.lib")
  if(WGC_SOURCE_MANIFEST)
    ExternalProject_Add_StepDependencies(wgc_sodium_build build "${package_targets}")
  endif()
  add_library(wgc_sodium STATIC IMPORTED GLOBAL)
  set_target_properties(wgc_sodium PROPERTIES IMPORTED_LOCATION "${prefix}/lib/libsodium.lib"
    INTERFACE_INCLUDE_DIRECTORIES "${prefix}/include"
    INTERFACE_COMPILE_DEFINITIONS SODIUM_STATIC
    INTERFACE_LINK_LIBRARIES advapi32)
  add_dependencies(wgc_sodium wgc_sodium_build)
  set(WGC_SODIUM_SOURCE "${source}" PARENT_SCOPE)
  set(WGC_SODIUM_LIBRARY "${prefix}/lib/libsodium.lib" PARENT_SCOPE)
endfunction()
