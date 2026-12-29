# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

include_guard(GLOBAL)
include(CMakeParseArguments)

function(wgc_select_backend output)
  if(CMAKE_SYSTEM_NAME STREQUAL "Windows")
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "MSVC" OR NOT CMAKE_CXX_COMPILER_ID STREQUAL "MSVC" OR
       NOT CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "x64" OR
       NOT CMAKE_CXX_COMPILER_ARCHITECTURE_ID STREQUAL "x64" OR
       NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(AMD64|amd64|x86_64)$" OR
       NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR CMAKE_CROSSCOMPILING)
      message(FATAL_ERROR "Unsupported production target: native MSVC Windows x64 required")
    endif()
    include(CheckCSourceCompiles)
    include(CheckCXXSourceCompiles)
    file(SHA256 "${CMAKE_CURRENT_FUNCTION_LIST_FILE}" module_digest)
    string(TOUPPER "${CMAKE_BUILD_TYPE}" configuration)
    string(SHA256 identity "${module_digest}|${CMAKE_SYSTEM_NAME}|${CMAKE_SYSTEM_PROCESSOR}|${CMAKE_C_COMPILER}|${CMAKE_C_COMPILER_VERSION}|${CMAKE_CXX_COMPILER}|${CMAKE_CXX_COMPILER_VERSION}|${CMAKE_C_FLAGS}|${CMAKE_CXX_FLAGS}|${CMAKE_BUILD_TYPE}|${CMAKE_C_FLAGS_${configuration}}|${CMAKE_CXX_FLAGS_${configuration}}|${CMAKE_MSVC_RUNTIME_LIBRARY}")
    set(CMAKE_C_STANDARD 17)
    set(CMAKE_CXX_STANDARD 20)
    set(CMAKE_TRY_COMPILE_CONFIGURATION "${CMAKE_BUILD_TYPE}")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    set(CMAKE_REQUIRED_INCLUDES "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/../include")
    check_c_source_compiles("#include <wireguard_client.h>
#if !defined(_WIN64) || !defined(_M_X64) || defined(_M_ARM64EC)
#error wrong compiler target
#endif
_Static_assert(sizeof(void*) == 8 && sizeof(long) == 4, \"LLP64\");
struct Abi { char tag; void* pointer; };
_Static_assert(sizeof(struct Abi) == 16 && _Alignof(struct Abi) == 8, \"native alignment\");
_Static_assert(sizeof(wgc_config) == 128 && _Alignof(wgc_config) == 8, \"config ABI\");
_Static_assert(sizeof(wgc_tunnel_status) == 40 && _Alignof(wgc_tunnel_status) == 8, \"status ABI\");
int probe(void) { return 0; }" WGC_WINDOWS_C_ABI_${identity})
    check_cxx_source_compiles("#include <bit>
#include <wireguard_client.h>
#if !defined(_WIN64) || !defined(_M_X64) || defined(_M_ARM64EC)
#error wrong compiler target
#endif
static_assert(sizeof(void*) == 8 && sizeof(long) == 4);
static_assert(std::endian::native == std::endian::little);
struct Abi { char tag; void* pointer; };
static_assert(sizeof(Abi) == 16 && alignof(Abi) == 8);
static_assert(sizeof(wgc_config) == 128 && alignof(wgc_config) == 8);
static_assert(sizeof(wgc_tunnel_status) == 40 && alignof(wgc_tunnel_status) == 8);
int probe() { return 0; }" WGC_WINDOWS_ABI_${identity})
    if(NOT WGC_WINDOWS_C_ABI_${identity} OR NOT WGC_WINDOWS_ABI_${identity})
      message(FATAL_ERROR "Unsupported compiled target ABI for Windows x64")
    endif()
    set(${output} windows PARENT_SCOPE)
    return()
  endif()
  set(pointer_bytes 8)
  set(abi "defined(__x86_64__)")
  if(WGC_MUSL)
    if(NOT CMAKE_CROSSCOMPILING OR BUILD_TESTING)
      message(FATAL_ERROR "Use the musl cross build with BUILD_TESTING=OFF")
    endif()
    if(CMAKE_SYSTEM_PROCESSOR STREQUAL "arm")
      set(pointer_bytes 4)
      set(abi "defined(__arm__) && defined(__ARM_PCS_VFP)")
    elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64")
      set(abi "defined(__aarch64__)")
    elseif(CMAKE_SYSTEM_PROCESSOR STREQUAL "riscv64")
      set(abi "defined(__riscv) && __riscv_xlen == 64")
    elseif(NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
      message(FATAL_ERROR "Unsupported musl target")
    endif()
    foreach(lang IN ITEMS C CXX)
      execute_process(COMMAND "${CMAKE_${lang}_COMPILER}" -dumpmachine
        OUTPUT_VARIABLE triple OUTPUT_STRIP_TRAILING_WHITESPACE COMMAND_ERROR_IS_FATAL ANY)
      set(expected "${CMAKE_SYSTEM_PROCESSOR}-linux-musl")
      if(CMAKE_SYSTEM_PROCESSOR STREQUAL "arm")
        string(APPEND expected "eabihf")
      endif()
      if(NOT triple STREQUAL expected)
        message(FATAL_ERROR "Expected ${expected}, got ${triple}")
      endif()
    endforeach()
    set(WGC_HOST_TRIPLE "${expected}" PARENT_SCOPE)
  elseif(NOT CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$")
    message(FATAL_ERROR "Unsupported production target: ${CMAKE_SYSTEM_PROCESSOR}")
  endif()
  if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SIZEOF_VOID_P EQUAL pointer_bytes)
    message(FATAL_ERROR "Unsupported production target: ${CMAKE_SYSTEM_NAME}/${CMAKE_SYSTEM_PROCESSOR}/${CMAKE_SIZEOF_VOID_P}")
  endif()
  include(CheckCXXSourceCompiles)
  file(SHA256 "${CMAKE_CURRENT_FUNCTION_LIST_FILE}" module_digest)
  # Cache only for the actual target/compiler/flags. Build-host fields are
  # deliberately irrelevant, including while cross-compiling.
  string(SHA256 identity "${module_digest}|${CMAKE_SYSTEM_NAME}|${CMAKE_SYSTEM_PROCESSOR}|${CMAKE_CXX_COMPILER}|${CMAKE_CXX_COMPILER_VERSION}|${CMAKE_CXX_COMPILER_TARGET}|${CMAKE_SYSROOT}|${CMAKE_BUILD_TYPE}|${CMAKE_CXX_FLAGS}|${CMAKE_CXX_FLAGS_DEBUG}|${CMAKE_CXX_FLAGS_RELEASE}|${CMAKE_CXX_FLAGS_RELWITHDEBINFO}|${CMAKE_CXX_FLAGS_MINSIZEREL}")
  set(CMAKE_CXX_STANDARD 20)
  set(CMAKE_CXX_EXTENSIONS OFF)
  set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
  check_cxx_source_compiles("#include <bit>
#if !defined(__linux__) || !(${abi})
#error wrong compiler target
#endif
static_assert(sizeof(void*) == ${pointer_bytes} && sizeof(long) == ${pointer_bytes});
static_assert(std::endian::native == std::endian::little);
struct Abi { char tag; void* pointer; };
static_assert(sizeof(Abi) == 2 * ${pointer_bytes} && alignof(Abi) == ${pointer_bytes});
int probe() { return 0; }" "WGC_TARGET_ABI_${identity}")
  if(NOT WGC_TARGET_ABI_${identity})
    message(FATAL_ERROR "Unsupported compiled target ABI for ${CMAKE_SYSTEM_PROCESSOR}")
  endif()
  set(${output} linux PARENT_SCOPE)
endfunction()

function(wgc_register_files role)
  if(NOT role MATCHES "^(COMMON|ADAPTER|VENDOR|BACKEND|TEST|DEPENDENCY_PORT)$")
    message(FATAL_ERROR "Unknown source role: ${role}")
  endif()
  foreach(path IN LISTS ARGN)
    get_filename_component(path "${path}" ABSOLUTE BASE_DIR "${CMAKE_CURRENT_SOURCE_DIR}")
    if(NOT EXISTS "${path}" OR IS_DIRECTORY "${path}")
      message(FATAL_ERROR "Registered source missing: ${path}")
    endif()
    set_property(GLOBAL APPEND PROPERTY WGC_REGISTERED_FILES "${path}")
    set_property(GLOBAL APPEND PROPERTY WGC_${role}_FILES "${path}")
  endforeach()
endfunction()

function(wgc_configure_cpp_target target role)
  target_compile_features(${target} PRIVATE cxx_std_20)
  set_target_properties(${target} PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
  target_compile_options(${target} PRIVATE
    $<$<COMPILE_LANG_AND_ID:CXX,GNU,Clang>:-Wall;-Wextra;-Werror;-pedantic-errors>
    $<$<COMPILE_LANG_AND_ID:CXX,MSVC>:/W4;/WX;/EHsc;/permissive-;/Zc:__cplusplus>)
  get_target_property(sources ${target} SOURCES)
  wgc_register_files(${role} ${sources})
  set_property(GLOBAL APPEND PROPERTY WGC_COMPILE_TARGETS ${target})
endfunction()

function(wgc_common_objects target)
  add_library(${target} OBJECT ${ARGN})
  wgc_configure_cpp_target(${target} COMMON)
  set_property(GLOBAL APPEND PROPERTY WGC_PORTABLE_OBJECT_TARGETS ${target})
endfunction()

function(wgc_vendor_adapter_objects target)
  add_library(${target} OBJECT ${ARGN})
  wgc_configure_cpp_target(${target} ADAPTER)
  set_property(GLOBAL APPEND PROPERTY WGC_PORTABLE_OBJECT_TARGETS ${target})
endfunction()

function(wgc_vendor_c_objects target)
  add_library(${target} OBJECT ${ARGN})
  target_compile_features(${target} PRIVATE c_std_17)
  set_target_properties(${target} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  wgc_register_files(VENDOR ${ARGN})
  set_property(GLOBAL APPEND PROPERTY WGC_COMPILE_TARGETS ${target})
endfunction()

function(wgc_vendor_bridge_objects target)
  add_library(${target} OBJECT ${ARGN})
  target_compile_features(${target} PRIVATE c_std_17)
  set_target_properties(${target} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
  wgc_register_files(ADAPTER ${ARGN})
  set_property(GLOBAL APPEND PROPERTY WGC_COMPILE_TARGETS ${target})
  set_property(GLOBAL APPEND PROPERTY WGC_PORTABLE_OBJECT_TARGETS ${target})
endfunction()

function(_wgc_mark_backend target kind)
  # CMake's compatible-interface check is additional protection. Explicit graph
  # validation below also covers object-only combinations and raw object use.
  set_property(TARGET ${target} PROPERTY INTERFACE_WGC_BACKEND "${kind}:${target}")
  set_property(TARGET ${target} APPEND PROPERTY COMPATIBLE_INTERFACE_STRING WGC_BACKEND)
endfunction()

function(_wgc_collect_backends target visited output)
  if(NOT TARGET ${target} OR target IN_LIST visited)
    set(${output} "" PARENT_SCOPE)
    return()
  endif()
  list(APPEND visited "${target}")
  set(found)
  get_target_property(marker ${target} INTERFACE_WGC_BACKEND)
  if(marker)
    list(APPEND found "${target}")
  endif()
  foreach(property IN ITEMS LINK_LIBRARIES INTERFACE_LINK_LIBRARIES SOURCES)
    get_target_property(dependencies ${target} ${property})
    foreach(dependency IN LISTS dependencies)
      if(dependency MATCHES "^\\$<(LINK_ONLY|TARGET_OBJECTS):([^>]+)>$")
        set(dependency "${CMAKE_MATCH_2}")
      elseif(dependency MATCHES "\\$<" AND
             (NOT property STREQUAL "SOURCES" OR dependency MATCHES "TARGET_OBJECTS"))
        message(FATAL_ERROR "WGC_BACKEND unsupported conditional link/object expression in ${target}: ${dependency}; select backend by target system")
      endif()
      if(TARGET "${dependency}")
        _wgc_collect_backends("${dependency}" "${visited}" children)
        list(APPEND found ${children})
      endif()
    endforeach()
  endforeach()
  list(REMOVE_DUPLICATES found)
  set(${output} "${found}" PARENT_SCOPE)
endfunction()

function(wgc_require_production_backend target)
  _wgc_collect_backends(${target} "" backends)
  list(LENGTH backends count)
  if(NOT count EQUAL 1)
    message(FATAL_ERROR "WGC_BACKEND requires exactly one production backend for ${target}: ${backends}")
  endif()
  list(GET backends 0 backend)
  get_target_property(marker ${backend} INTERFACE_WGC_BACKEND)
  wgc_select_backend(selected)
  if(NOT marker MATCHES "^${selected}:")
    message(FATAL_ERROR "WGC_BACKEND test backend cannot satisfy production ${target}")
  endif()
endfunction()

function(_wgc_validate_directory_backends directory)
  get_property(targets DIRECTORY "${directory}" PROPERTY BUILDSYSTEM_TARGETS)
  foreach(target IN LISTS targets)
    _wgc_collect_backends(${target} "" backends)
    list(LENGTH backends count)
    if(count GREATER 1)
      message(FATAL_ERROR "WGC_BACKEND multiple implementations linked into ${target}: ${backends}")
    endif()
  endforeach()
  get_property(children DIRECTORY "${directory}" PROPERTY SUBDIRECTORIES)
  foreach(child IN LISTS children)
    _wgc_validate_directory_backends("${child}")
  endforeach()
endfunction()

function(wgc_platform_objects target)
  wgc_select_backend(backend)
  add_library(${target} OBJECT ${ARGN})
  wgc_configure_cpp_target(${target} BACKEND)
  string(TOUPPER "${backend}" native)
  target_compile_definitions(${target} PRIVATE WGC_NATIVE_BACKEND_${native}=1)
  _wgc_mark_backend(${target} "${backend}")
endfunction()

function(wgc_test_backend target)
  if(NOT BUILD_TESTING)
    message(FATAL_ERROR "Test backend requires BUILD_TESTING; unavailable to production")
  endif()
  add_library(${target} STATIC ${ARGN})
  wgc_configure_cpp_target(${target} TEST)
  target_compile_definitions(${target} PRIVATE WGC_TEST_FAKE_RUNTIME=1)
  _wgc_mark_backend(${target} test-fake)
endfunction()

function(wgc_add_boundary_checks prefix)
  cmake_parse_arguments(ARG "" "" "ROOTS;COMMON_OBJECTS" ${ARGN})
  _wgc_validate_directory_backends("${CMAKE_CURRENT_SOURCE_DIR}")
  set(roots)
  foreach(root IN LISTS ARG_ROOTS)
    get_filename_component(root "${root}" ABSOLUTE)
    list(APPEND roots "${root}")
  endforeach()
  set(manifest "${CMAKE_CURRENT_BINARY_DIR}/${prefix}-sources.cmake")
  file(WRITE "${manifest}" "set(WGC_ROOTS [==[${roots}]==])\n")
  foreach(property IN ITEMS REGISTERED COMMON ADAPTER)
    get_property(files GLOBAL PROPERTY WGC_${property}_FILES)
    list(REMOVE_DUPLICATES files)
    file(APPEND "${manifest}" "set(WGC_${property}_FILES [==[${files}]==])\n")
  endforeach()
  get_property(targets GLOBAL PROPERTY WGC_COMPILE_TARGETS)
  set(compiled)
  foreach(target IN LISTS targets)
    # SDK paths, native switches and defines must not become usage requirements.
    foreach(property IN ITEMS INTERFACE_INCLUDE_DIRECTORIES INTERFACE_COMPILE_DEFINITIONS
                              INTERFACE_COMPILE_OPTIONS INTERFACE_COMPILE_FEATURES)
      get_target_property(value ${target} ${property})
      if(value)
        message(FATAL_ERROR "Private compile settings leaked from ${target}: ${property}=${value}")
      endif()
    endforeach()
    get_target_property(sources ${target} SOURCES)
    get_target_property(source_directory ${target} SOURCE_DIR)
    foreach(source IN LISTS sources)
      if(source MATCHES "\\.(c|cc|cpp|cxx)$")
        get_filename_component(source "${source}" ABSOLUTE BASE_DIR "${source_directory}")
        list(APPEND compiled "${source}")
      endif()
    endforeach()
  endforeach()
  list(REMOVE_DUPLICATES compiled)
  file(APPEND "${manifest}" "set(WGC_COMPILED_FILES [==[${compiled}]==])\n")
  execute_process(COMMAND "${CMAKE_COMMAND}" "-DMANIFEST=${manifest}"
    -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/checks/CheckSources.cmake"
    RESULT_VARIABLE result OUTPUT_VARIABLE output ERROR_VARIABLE errors)
  if(NOT result EQUAL 0)
    message(FATAL_ERROR "Source boundary check failed:\n${output}${errors}")
  endif()
  if(WIN32)
    # Compile settings are a production gate even when CTest is disabled.
    add_custom_target(${prefix}-commands-check ALL COMMAND "${CMAKE_COMMAND}"
      "-DMANIFEST=${manifest}" "-DDATABASE=${CMAKE_BINARY_DIR}/compile_commands.json"
      -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/checks/CheckCommands.cmake" VERBATIM)
    foreach(target IN LISTS targets)
      add_dependencies(${target} ${prefix}-commands-check)
    endforeach()
  endif()
  if(BUILD_TESTING)
    add_test(NAME ${prefix}-sources COMMAND "${CMAKE_COMMAND}" "-DMANIFEST=${manifest}"
      -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/checks/CheckSources.cmake")
    add_test(NAME ${prefix}-commands COMMAND "${CMAKE_COMMAND}" "-DMANIFEST=${manifest}"
      "-DDATABASE=${CMAKE_BINARY_DIR}/compile_commands.json"
      -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/checks/CheckCommands.cmake")
    set_tests_properties(${prefix}-sources ${prefix}-commands PROPERTIES LABELS portability TIMEOUT 10)
    get_property(portable_objects GLOBAL PROPERTY WGC_PORTABLE_OBJECT_TARGETS)
    list(APPEND portable_objects ${ARG_COMMON_OBJECTS})
    list(REMOVE_DUPLICATES portable_objects)
    foreach(target IN LISTS portable_objects)
      set(import_tool "${CMAKE_NM}")
      if(WIN32)
        set(import_tool "${WGC_DUMPBIN}")
      endif()
      add_test(NAME ${prefix}-imports-${target} COMMAND "${CMAKE_COMMAND}"
        "-DNM=${import_tool}" "-DWGC_COFF=${WIN32}" "-DOBJECTS=$<TARGET_OBJECTS:${target}>"
        -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/checks/CheckImports.cmake")
      set_tests_properties(${prefix}-imports-${target} PROPERTIES LABELS portability TIMEOUT 10)
    endforeach()
  endif()
endfunction()

function(wgc_add_production_archive_check prefix target)
  get_target_property(kind ${target} TYPE)
  if(NOT kind STREQUAL "STATIC_LIBRARY")
    message(FATAL_ERROR "Production archive check requires a static library: ${target}")
  endif()
  wgc_require_production_backend(${target})
  if(BUILD_TESTING)
    add_test(NAME ${prefix}-production-archive-${target} COMMAND "${CMAKE_COMMAND}"
      "-DNM=${CMAKE_NM}" "-DAR=${CMAKE_AR}" "-DARCHIVE=$<TARGET_FILE:${target}>"
      -P "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/checks/CheckProductionArchive.cmake")
    set_tests_properties(${prefix}-production-archive-${target} PROPERTIES LABELS portability TIMEOUT 10)
  endif()
endfunction()
