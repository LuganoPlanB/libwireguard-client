# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

# Finalize the same production graph used on Linux. Only private adapters need
# upstream platform declarations; common C++ objects retain their clean inputs.
find_program(WGC_CLIENT_POWERSHELL NAMES pwsh.exe REQUIRED)
find_program(WGC_DUMPBIN NAMES dumpbin.exe REQUIRED)
foreach(target IN ITEMS wgc_windows_engine wgc_windows_lwip)
  set_property(GLOBAL APPEND PROPERTY WGC_COMPILE_TARGETS ${target})
endforeach()
get_property(portable GLOBAL PROPERTY WGC_PORTABLE_OBJECT_TARGETS)
foreach(target IN LISTS portable)
  get_target_property(sources ${target} SOURCES)
  foreach(source IN LISTS sources)
    get_property(adapters GLOBAL PROPERTY WGC_ADAPTER_FILES)
    if(source IN_LIST adapters)
      target_compile_definitions(${target} PRIVATE SODIUM_STATIC)
      target_include_directories(${target} BEFORE PRIVATE "${WGC_WINDOWS_LWIP_PORT}")
    endif()
  endforeach()
  add_dependencies(${target} wgc_sodium_build)
  add_custom_target(${target}_client_imports ALL
    COMMAND "${CMAKE_COMMAND}" "-DNM=${WGC_DUMPBIN}" -DWGC_COFF=ON
      "-DOBJECTS=$<TARGET_OBJECTS:${target}>"
      -P "${PROJECT_SOURCE_DIR}/cmake/checks/CheckImports.cmake"
    DEPENDS ${target} VERBATIM)
endforeach()
foreach(target IN ITEMS wgc_bind_bridge wgc_packets_bridge wgc_engine_bridge)
  target_include_directories(${target} SYSTEM PRIVATE "${nt}/include" "${nt}/src")
  target_compile_definitions(${target} PRIVATE WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0602 WG_MEMORY_CONSTRAINED=1)
  target_compile_options(${target} PRIVATE /experimental:c11atomics /W4 /WX)
endforeach()
set(vendors "${CMAKE_CURRENT_BINARY_DIR}/client-vendors.json")
file(GENERATE OUTPUT "${vendors}" CONTENT
  "[\"$<TARGET_FILE:wgc_windows_engine>\",\"$<TARGET_FILE:wgc_windows_lwip>\",\"${WGC_SODIUM_LIBRARY}\"]\n")
# The portable clock is first-party C++, with reserved private bridges and STL
# COMDATs. Keep it in the consumer archive; map only its sys_now hook.
target_link_libraries(${WGC_CLIENT_TARGET} PRIVATE wgc_lwip_clock)
set(consumers "${CMAKE_CURRENT_BINARY_DIR}/client-consumers.json")
file(GENERATE OUTPUT "${consumers}" CONTENT "[\"$<TARGET_FILE:${WGC_CLIENT_TARGET}>\"]\n")
set(library "${CMAKE_CURRENT_BINARY_DIR}/wireguard-client.lib")
set(package_arguments "")
set(package_dependencies "")
if(WGC_SOURCE_MANIFEST)
  # A distribution uses path-sanitized copies of producer objects. Compiler
  # flags, producer libraries and the existing archive audits stay unchanged.
  set(package_roots "[]")
  set(index 0)
  foreach(path IN ITEMS "${PROJECT_SOURCE_DIR}" "${PROJECT_BINARY_DIR}" "${WGC_INPUT_DIR}")
    file(TO_CMAKE_PATH "${path}" path)
    string(JSON package_roots SET "${package_roots}" ${index} "\"${path}\"")
    math(EXPR index "${index}+1")
  endforeach()
  set(package_file "${CMAKE_CURRENT_BINARY_DIR}/client-package-roots.json")
  file(GENERATE OUTPUT "${package_file}" CONTENT "${package_roots}\n")
  set(package_arguments -PackageRootsFile "${package_file}")
  set(package_dependencies "${package_file}" "${CMAKE_CURRENT_LIST_DIR}/CoffPackage.cs")
endif()
add_custom_command(OUTPUT "${library}" "${library}.inventory.json"
  COMMAND "${WGC_CLIENT_POWERSHELL}" -NoLogo -NoProfile -NonInteractive
    -File "${CMAKE_CURRENT_LIST_DIR}/Build-Client.ps1"
    -VendorsFile "${vendors}" -ConsumersFile "${consumers}" -Library "${library}" -Librarian "${CMAKE_AR}" ${package_arguments}
  COMMAND "${CMAKE_COMMAND}" -DWGC_COFF=ON "-DNM=${WGC_DUMPBIN}" "-DAR=${CMAKE_AR}"
    "-DARCHIVE=${library}" -P "${PROJECT_SOURCE_DIR}/cmake/checks/CheckProductionArchive.cmake"
  DEPENDS ${WGC_CLIENT_TARGET} wgc_windows_engine wgc_windows_lwip wgc_lwip_clock wgc_sodium_build
    "$<TARGET_FILE:${WGC_CLIENT_TARGET}>" "$<TARGET_FILE:wgc_windows_engine>"
    "$<TARGET_FILE:wgc_windows_lwip>" "${WGC_SODIUM_LIBRARY}" $<TARGET_OBJECTS:wgc_lwip_clock>
    "${vendors}" "${consumers}" "${CMAKE_CURRENT_LIST_DIR}/Build-Client.ps1" ${package_dependencies}
    "${CMAKE_CURRENT_LIST_DIR}/CoffNamespace.cs" "${CMAKE_CURRENT_LIST_DIR}/Namespace-Coff.ps1"
    "${CMAKE_CURRENT_LIST_DIR}/Assemble-Coff.ps1" "${PROJECT_SOURCE_DIR}/cmake/checks/CheckProductionArchive.cmake"
  VERBATIM)
add_custom_target(wgc_client_archive ALL DEPENDS "${library}" "${library}.inventory.json")
add_library(wireguard-client STATIC IMPORTED GLOBAL)
set_target_properties(wireguard-client PROPERTIES IMPORTED_LOCATION "${library}"
  INTERFACE_LINK_LIBRARIES "ws2_32;synchronization;advapi32;uuid")
add_dependencies(wireguard-client wgc_client_archive)
if(BUILD_TESTING)
  foreach(language IN ITEMS c cpp)
    add_executable(client_header_${language} "${PROJECT_SOURCE_DIR}/tests/api/header.${language}")
    target_include_directories(client_header_${language} PRIVATE "${PROJECT_SOURCE_DIR}/include")
    target_link_libraries(client_header_${language} PRIVATE wireguard-client)
    set_target_properties(client_header_${language} PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF
      CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF LINKER_LANGUAGE CXX)
    set_property(GLOBAL APPEND PROPERTY WGC_COMPILE_TARGETS client_header_${language})
    add_test(NAME client_header_${language} COMMAND client_header_${language})
  endforeach()
  include("${CMAKE_CURRENT_LIST_DIR}/Contracts.cmake")
endif()
