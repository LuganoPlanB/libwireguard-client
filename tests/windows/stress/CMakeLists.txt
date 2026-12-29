# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later
cmake_minimum_required(VERSION 3.21)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
project(wgc_windows_stress LANGUAGES C CXX)
if(NOT MSVC OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT WIN32)
  message(FATAL_ERROR "Native MSVC x64 Windows required")
endif()
set(WGC_STRESS_ARCHIVE "" CACHE FILEPATH "Complete current SDK archive")
if(NOT EXISTS "${WGC_STRESS_ARCHIVE}")
  message(FATAL_ERROR "Complete SDK archive required")
endif()
get_filename_component(root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
add_executable(sdk_stress client.cpp runtime.cpp)
target_include_directories(sdk_stress PRIVATE "${root}/include" "${root}/src" "${root}/examples/portable-client")
target_compile_features(sdk_stress PRIVATE cxx_std_20)
set_target_properties(sdk_stress PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
target_compile_options(sdk_stress PRIVATE /W4 /WX /permissive-)
target_link_libraries(sdk_stress PRIVATE "${WGC_STRESS_ARCHIVE}" ws2_32 synchronization advapi32 uuid psapi)

# Compile the portable resource-limit fixture against the matching built private
# headers. Namespace only these test objects using the SDK's verified vendor map.
get_filename_component(sdk "${WGC_STRESS_ARCHIVE}" DIRECTORY)
set(nt "${sdk}/private-deps/source/noisetun")
set(lw "${sdk}/private-deps/source/lwip")
if(NOT EXISTS "${sdk}/client-vendors.json" OR NOT EXISTS "${nt}/src/device/wg_pools.h")
  message(FATAL_ERROR "Matching complete SDK build tree required for private resource fixture")
endif()
set(stress_lookup_wrapper "__wrap__ZN3wgc3dns6lookupERNS_6TunnelERKNS_10ConfigViewESt17basic_string_viewIcSt11char_traitsIcEENS_13AddressFamilyENS_8DeadlineESt4spanINS_7AddressELm18446744073709551615EERm")
add_library(stress_limits_objects OBJECT "${root}/tests/stress/limits.cpp" "${root}/tests/stress/limits_bridge.c" resolver.cpp)
set_target_properties(stress_limits_objects PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF
  CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
target_compile_definitions(stress_limits_objects PRIVATE "${stress_lookup_wrapper}=stress_lookup"
  SODIUM_STATIC WIN32_LEAN_AND_MEAN NOMINMAX _WIN32_WINNT=0x0602 WG_MEMORY_CONSTRAINED=1)
target_compile_options(stress_limits_objects PRIVATE /W4 /WX $<$<COMPILE_LANGUAGE:C>:/experimental:c11atomics>
  $<$<COMPILE_LANGUAGE:CXX>:/permissive->)
target_include_directories(stress_limits_objects PRIVATE "${root}/include" "${root}/src" "${root}/tests/stress"
  "${root}/examples/portable-client" "${sdk}/private-deps/bundle")
target_include_directories(stress_limits_objects SYSTEM PRIVATE "${nt}/include" "${nt}/src"
  "${root}/cmake/windows/lwip" "${root}/cmake/ports/lwip" "${lw}/src/include"
  "${sdk}/private-deps/sodium-install/include")
find_program(powershell NAMES pwsh.exe REQUIRED)
set(inputs "${CMAKE_CURRENT_BINARY_DIR}/limits-consumers.json")
file(GENERATE OUTPUT "${inputs}" CONTENT "[\"$<JOIN:$<TARGET_OBJECTS:stress_limits_objects>,\",\">\"]\n")
set(library "${CMAKE_CURRENT_BINARY_DIR}/limits-consumers.lib")
add_custom_command(OUTPUT "${library}" "${library}.inventory.json"
  COMMAND "${powershell}" -NoLogo -NoProfile -NonInteractive
    -File "${root}/tests/windows/contract/Consumers.ps1" -VendorsFile "${sdk}/client-vendors.json"
    -ConsumersFile "${inputs}" -NamespaceDirectory "${CMAKE_CURRENT_BINARY_DIR}/limits-namespace"
    -Library "${library}" -Librarian "${CMAKE_AR}"
  DEPENDS stress_limits_objects $<TARGET_OBJECTS:stress_limits_objects> "${inputs}"
    "${WGC_STRESS_ARCHIVE}" "${sdk}/client-vendors.json"
    "${root}/tests/windows/contract/Consumers.ps1" "${root}/tests/windows/contract/Observers.ps1"
    "${root}/cmake/windows/CoffNamespace.cs" "${root}/cmake/windows/Namespace-Coff.ps1"
  VERBATIM)
add_custom_target(stress_limits_archive DEPENDS "${library}" "${library}.inventory.json")
add_executable(sdk_limits "${root}/tests/windows/contract/anchor.cpp")
set_target_properties(sdk_limits PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
add_dependencies(sdk_limits stress_limits_archive)
target_link_options(sdk_limits PRIVATE "/WHOLEARCHIVE:${library}")
target_link_libraries(sdk_limits PRIVATE "${library}" "${WGC_STRESS_ARCHIVE}" ws2_32 synchronization advapi32 uuid)
