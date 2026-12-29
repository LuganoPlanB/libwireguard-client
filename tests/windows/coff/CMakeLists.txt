# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.21)
get_filename_component(WGC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
include("${WGC_ROOT}/cmake/probes/VerifyInputs.cmake")
wgc_verify_inputs("${WGC_INPUT_DIR}")
project(wgc_windows_coff_probe LANGUAGES C CXX)
if(NOT DEFINED CMAKE_MSVC_RUNTIME_LIBRARY)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
include("${WGC_ROOT}/cmake/windows/Engine.cmake")
find_program(WGC_POWERSHELL NAMES pwsh.exe REQUIRED)
include(CTest)
add_library(coff_clock OBJECT clock.c)
set_target_properties(coff_clock PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
target_compile_options(coff_clock PRIVATE /W4 /WX /guard:cf)
set(namespace "${CMAKE_CURRENT_BINARY_DIR}/namespace")
add_custom_command(OUTPUT "${namespace}/inventory.json"
  COMMAND "${CMAKE_COMMAND}" -E rm -rf "${namespace}"
  COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
    -File "${WGC_ROOT}/tests/windows/coff/namespace.ps1"
    -Engine "$<TARGET_FILE:wgc_windows_engine>" -Stack "$<TARGET_FILE:wgc_windows_lwip>"
    -Sodium "${WGC_SODIUM_LIBRARY}" -Clock "$<TARGET_OBJECTS:coff_clock>" -OutputDirectory "${namespace}"
  DEPENDS wgc_windows_engine wgc_windows_lwip wgc_sodium_build coff_clock
    "$<TARGET_FILE:wgc_windows_engine>" "$<TARGET_FILE:wgc_windows_lwip>"
    "${WGC_SODIUM_LIBRARY}" $<TARGET_OBJECTS:coff_clock>
    "${WGC_ROOT}/cmake/windows/Namespace-Coff.ps1" "${WGC_ROOT}/cmake/windows/CoffNamespace.cs"
    "${CMAKE_CURRENT_SOURCE_DIR}/namespace.ps1"
  VERBATIM)
add_custom_target(coff_namespace ALL DEPENDS "${namespace}/inventory.json")
# A real callback bridge compiles with unchanged vendor/CRT declarations. Map
# its references after compilation, preserving all compiler/CRT metadata.
add_library(coff_bridge OBJECT "${WGC_ROOT}/tests/windows/engine/bridge.c")
target_include_directories(coff_bridge PRIVATE "${nt}/include" "${nt}/src" "${WGC_ROOT}/cmake/probes")
target_link_libraries(coff_bridge PRIVATE wgc_sodium)
target_compile_definitions(coff_bridge PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0602 WG_MEMORY_CONSTRAINED=1)
target_compile_options(coff_bridge PRIVATE /experimental:c11atomics)
set_target_properties(coff_bridge PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
add_library(coff_stack OBJECT stack.c)
add_library(coff_layout OBJECT "${WGC_ROOT}/tests/windows/engine/layout.c")
foreach(target IN ITEMS coff_stack coff_layout)
  target_include_directories(${target} PRIVATE "${WGC_WINDOWS_LWIP_PORT}" "${lw}/src/include" "${WGC_ROOT}/cmake/ports/lwip")
  target_link_libraries(${target} PRIVATE wgc_sodium)
  target_compile_definitions(${target} PRIVATE _CRT_SECURE_NO_WARNINGS)
  target_compile_options(${target} PRIVATE /W4 /WX)
  set_target_properties(${target} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
endforeach()
set(additional_consumers "${CMAKE_CURRENT_BINARY_DIR}/stack-consumers.json")
file(GENERATE OUTPUT "${additional_consumers}" CONTENT
  "[\"$<TARGET_OBJECTS:coff_stack>\",\"$<TARGET_OBJECTS:coff_layout>\"]\n")
add_custom_command(OUTPUT "${namespace}/consumers/inventory.json"
  COMMAND "${CMAKE_COMMAND}" -E rm -rf "${namespace}/consumers"
  COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
    -File "${CMAKE_CURRENT_SOURCE_DIR}/namespace.ps1" -Action Consume
    -Engine "$<TARGET_FILE:wgc_windows_engine>" -Stack "$<TARGET_FILE:wgc_windows_lwip>"
    -Sodium "${WGC_SODIUM_LIBRARY}" -Clock "$<TARGET_OBJECTS:coff_clock>" -OutputDirectory "${namespace}"
    -Bridge "$<TARGET_OBJECTS:coff_bridge>"
    -AdditionalConsumersFile "${additional_consumers}"
  DEPENDS coff_namespace coff_bridge coff_stack coff_layout "${namespace}/inventory.json"
    $<TARGET_OBJECTS:coff_bridge> $<TARGET_OBJECTS:coff_stack> $<TARGET_OBJECTS:coff_layout> "${additional_consumers}"
    "${CMAKE_CURRENT_SOURCE_DIR}/namespace.ps1"
  VERBATIM)
add_custom_target(coff_consumers ALL DEPENDS "${namespace}/consumers/inventory.json")
add_test(NAME coff_namespace_audit COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
  -File "${CMAKE_CURRENT_SOURCE_DIR}/namespace.ps1" -Action Audit
  -Engine "$<TARGET_FILE:wgc_windows_engine>" -Stack "$<TARGET_FILE:wgc_windows_lwip>"
  -Sodium "${WGC_SODIUM_LIBRARY}" -Clock "$<TARGET_OBJECTS:coff_clock>" -OutputDirectory "${namespace}"
  -Bridge "$<TARGET_OBJECTS:coff_bridge>" -AdditionalConsumersFile "${additional_consumers}")
add_test(NAME coff_namespace_controls COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
  -File "${WGC_ROOT}/tests/windows/coff-namespace.Tests.ps1" -WorkDirectory "${CMAKE_CURRENT_BINARY_DIR}/controls")
add_test(NAME coff_inspection_controls COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
  -File "${WGC_ROOT}/tests/windows/coff-inspection.Tests.ps1")
set_tests_properties(coff_namespace_audit coff_namespace_controls coff_inspection_controls PROPERTIES TIMEOUT 90)
include("${WGC_ROOT}/cmake/windows/Bundle.cmake")
wgc_windows_flat_archive(wgc_coff_bundle NAMESPACE "${namespace}"
  STAMP "${namespace}/consumers/inventory.json"
  VENDOR_INPUTS "$<TARGET_FILE:wgc_windows_engine>" "$<TARGET_FILE:wgc_windows_lwip>"
    "${WGC_SODIUM_LIBRARY}" "$<TARGET_OBJECTS:coff_clock>"
  CONSUMER_INPUTS "$<TARGET_OBJECTS:coff_bridge>" "$<TARGET_OBJECTS:coff_stack>" "$<TARGET_OBJECTS:coff_layout>"
  DEPENDS coff_consumers)
add_library(coff_collision STATIC collision.c)
foreach(language IN ITEMS c cpp)
  foreach(order IN ITEMS before after)
    set(target "coff_${language}_${order}")
    add_executable(${target} "client.${language}")
    target_include_directories(${target} PRIVATE "${WGC_ROOT}/cmake/probes")
    if(order STREQUAL before)
      target_link_libraries(${target} PRIVATE coff_collision wgc_coff_bundle)
    else()
      target_link_libraries(${target} PRIVATE wgc_coff_bundle coff_collision)
    endif()
    target_compile_options(${target} PRIVATE /W4 /WX
      $<$<COMPILE_LANGUAGE:CXX>:/EHsc;/permissive-;/Zc:__cplusplus>)
    target_link_options(${target} PRIVATE "/MAP:${CMAKE_CURRENT_BINARY_DIR}/${target}.map" /GUARD:CF)
    set_target_properties(${target} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF
      CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF LINKER_LANGUAGE CXX)
    foreach(mode IN ITEMS inline workers)
      set(value 0)
      if(mode STREQUAL inline)
        set(value 1)
      endif()
      add_test(NAME "${target}_${mode}" COMMAND ${target})
      set_tests_properties("${target}_${mode}" PROPERTIES TIMEOUT 30 ENVIRONMENT "WG_INLINE_CRYPTO=${value}")
    endforeach()
  endforeach()
endforeach()
set_target_properties(coff_collision PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF)
add_library(coff_negative OBJECT negative.cpp)
target_include_directories(coff_negative PRIVATE "${WGC_ROOT}/cmake/probes")
target_compile_options(coff_negative PRIVATE /W4 /WX /EHsc /permissive- /Zc:__cplusplus)
set_target_properties(coff_negative PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
add_test(NAME coff_flat_audit COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
  -File "${WGC_ROOT}/cmake/windows/Bundle-Coff.ps1" -Action Audit
  -InputsFile "${CMAKE_CURRENT_BINARY_DIR}/wgc_coff_bundle.inputs.json"
  -NamespaceDirectory "${namespace}" -Library "$<TARGET_FILE:wgc_coff_bundle>")
set_tests_properties(coff_flat_audit PROPERTIES TIMEOUT 90)
add_test(NAME coff_negative_links COMMAND "${WGC_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
  -File "${WGC_ROOT}/tests/windows/coff-link-negative.Tests.ps1" -BuildDirectory "${CMAKE_CURRENT_BINARY_DIR}"
  -Linker "${CMAKE_LINKER}" -Librarian "${CMAKE_AR}" -Compiler "${CMAKE_CXX_COMPILER}"
  -ClientObject "$<TARGET_OBJECTS:coff_negative>" -CollisionLibrary "$<TARGET_FILE:coff_collision>"
  -Configuration "${CMAKE_BUILD_TYPE}")
set_tests_properties(coff_negative_links PROPERTIES TIMEOUT 120)
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/artifacts.txt" CONTENT
  "$<TARGET_FILE:wgc_windows_engine>\n$<TARGET_FILE:wgc_windows_lwip>\n${WGC_SODIUM_LIBRARY}\n$<TARGET_OBJECTS:coff_clock>\n$<TARGET_OBJECTS:coff_bridge>\n$<TARGET_OBJECTS:coff_stack>\n$<TARGET_OBJECTS:coff_layout>\n$<TARGET_FILE:wgc_coff_bundle>\n$<TARGET_FILE:coff_c_before>\n$<TARGET_FILE:coff_c_after>\n$<TARGET_FILE:coff_cpp_before>\n$<TARGET_FILE:coff_cpp_after>\n")
