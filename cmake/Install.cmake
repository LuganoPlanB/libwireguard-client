# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

# The archive already absorbs PRIVATE object libraries. Its installed interface
# therefore needs only the public header and the system threading requirement.
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
foreach(dir IN ITEMS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR CMAKE_INSTALL_DATADIR)
  if(IS_ABSOLUTE "${${dir}}" OR "${${dir}}" MATCHES "(^|/)\\.\\.(/|$)")
    message(FATAL_ERROR "Relocatable SDK requires relative ${dir}")
  endif()
endforeach()
if(WIN32)
  include("${CMAKE_CURRENT_LIST_DIR}/windows/Install.cmake")
else()
set_target_properties(wireguard-client PROPERTIES EXPORT_NAME Client
  INTERFACE_LINK_LIBRARIES Threads::Threads)
target_include_directories(wireguard-client INTERFACE
  "$<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>"
  "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
install(TARGETS wireguard-client EXPORT WireGuardClientTargets
  ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(FILES "${PROJECT_SOURCE_DIR}/include/wireguard_client.h" DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
set(wgc_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/WireGuardClient")
configure_package_config_file("${CMAKE_CURRENT_LIST_DIR}/WireGuardClientConfig.cmake.in"
  "${PROJECT_BINARY_DIR}/WireGuardClientConfig.cmake" INSTALL_DESTINATION "${wgc_package_dir}")
write_basic_package_version_file("${PROJECT_BINARY_DIR}/WireGuardClientConfigVersion.cmake"
  VERSION "${PROJECT_VERSION}" COMPATIBILITY SameMajorVersion)
install(EXPORT WireGuardClientTargets NAMESPACE WireGuardClient:: DESTINATION "${wgc_package_dir}")
install(FILES "${PROJECT_BINARY_DIR}/WireGuardClientConfig.cmake"
  "${PROJECT_BINARY_DIR}/WireGuardClientConfigVersion.cmake" DESTINATION "${wgc_package_dir}")
# Compute from pcfiledir, including when a packager selects lib64 or lib/<ABI>.
file(RELATIVE_PATH WGC_PC_PREFIX "/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "/")
configure_file("${CMAKE_CURRENT_LIST_DIR}/wireguard-client.pc.in"
  "${PROJECT_BINARY_DIR}/wireguard-client.pc" @ONLY)
install(FILES "${PROJECT_BINARY_DIR}/wireguard-client.pc" DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")
endif()
set(wgc_data_dir "${CMAKE_INSTALL_DATADIR}/wireguard-client")
install(DIRECTORY "${WGC_LICENSE_DIR}/" DESTINATION "${wgc_data_dir}/licenses")
install(FILES "${PROJECT_SOURCE_DIR}/deps.lock" DESTINATION "${wgc_data_dir}")
install(FILES "${PROJECT_SOURCE_DIR}/cmake/ports/noisetun/SecureTeardown.cmake"
  "${PROJECT_SOURCE_DIR}/cmake/ports/lwip/lwipopts.h" DESTINATION "${wgc_data_dir}/patches")
install(FILES "${PROJECT_SOURCE_DIR}/LICENSE" "${PROJECT_SOURCE_DIR}/AGENTS.md" "${PROJECT_SOURCE_DIR}/README.md" DESTINATION "${wgc_data_dir}")
install(FILES "${PROJECT_SOURCE_DIR}/benchmarks/README.md" DESTINATION "${wgc_data_dir}/benchmarks")
install(DIRECTORY "${PROJECT_SOURCE_DIR}/docs/" DESTINATION "${wgc_data_dir}/docs" FILES_MATCHING PATTERN "*.md")
install(DIRECTORY "${PROJECT_SOURCE_DIR}/examples/portable-client/"
  DESTINATION "${wgc_data_dir}/examples/portable-client"
  FILES_MATCHING PATTERN "*.h" PATTERN "*.hpp" PATTERN "*.cpp" PATTERN "*.c" PATTERN "CMakeLists.txt")

# A configure-generated inventory needs no Python/Go in production-only builds.
file(READ "${PROJECT_SOURCE_DIR}/deps.lock" lock)
set(components "")
foreach(i RANGE 0 2)
  foreach(key IN ITEMS name revision origin sha256)
    string(JSON ${key} GET "${lock}" dependencies ${i} ${key})
  endforeach()
  string(JSON license GET "${lock}" dependencies ${i} licenses 0 spdx)
  if(name STREQUAL "noisetun")
    set(license "Apache-2.0 AND MIT")
  endif()
  if(i GREATER 0)
    string(APPEND components ",\n")
  endif()
  string(APPEND components "{\"type\":\"library\",\"bom-ref\":\"${name}\",\"name\":\"${name}\",\"version\":\"${revision}\",\"licenses\":[{\"expression\":\"${license}\"}],\"hashes\":[{\"alg\":\"SHA-256\",\"content\":\"${sha256}\"}],\"externalReferences\":[{\"type\":\"distribution\",\"url\":\"${origin}\"}]}")
endforeach()
file(WRITE "${PROJECT_BINARY_DIR}/sbom.cdx.json"
  "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\"metadata\":{\"component\":{\"type\":\"library\",\"bom-ref\":\"wireguard-client\",\"name\":\"wireguard-client\",\"version\":\"${PROJECT_VERSION}\"}},\"components\":[${components}],\"dependencies\":[{\"ref\":\"wireguard-client\",\"dependsOn\":[\"noisetun\",\"lwip\",\"libsodium\"]}]}\n")
file(WRITE "${PROJECT_BINARY_DIR}/build-info.txt"
  "SDK version: ${PROJECT_VERSION} (experimental; production gates remain open)\nTarget: ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR}\nConfiguration: ${CMAKE_BUILD_TYPE}\nC: ${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION}\nC++: ${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION}\nC++ standard: 20 (implementation only)\nSee docs/sdk.md for compiler/libc qualification scope.\n")
if(WIN32)
  file(APPEND "${PROJECT_BINARY_DIR}/build-info.txt"
    "CRT: ${WGC_INSTALL_CRT}\nSystem libraries: ws2_32 synchronization advapi32 uuid\n")
  if(WGC_SOURCE_MANIFEST)
    file(APPEND "${PROJECT_BINARY_DIR}/build-info.txt"
      "Sodium diagnostics: relative source paths (/FC disabled before compilation)\nSodium tool scratch: scoped TEMP/TMP under the build root\nPackage debug paths: equal-width virtual roots; producer objects retained\n")
  endif()
endif()
install(FILES "${PROJECT_BINARY_DIR}/sbom.cdx.json" "${PROJECT_BINARY_DIR}/build-info.txt" DESTINATION "${wgc_data_dir}")
if(WGC_MUSL)
  install(TARGETS portable-c17 portable-client RUNTIME DESTINATION bin)
endif()
configure_file("${CMAKE_CURRENT_LIST_DIR}/InstallHashes.cmake.in"
  "${PROJECT_BINARY_DIR}/InstallHashes.cmake" @ONLY)
install(SCRIPT "${PROJECT_BINARY_DIR}/InstallHashes.cmake")
