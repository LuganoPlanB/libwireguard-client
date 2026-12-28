# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

add_executable(ip_dual_stack dual_stack.cpp)
target_include_directories(ip_dual_stack PRIVATE "${PROJECT_SOURCE_DIR}/include")
wgc_configure_cpp_target(ip_dual_stack TEST)
target_link_libraries(ip_dual_stack PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(ip_dual_stack wireguard-client)
add_executable(ip_mtu mtu.cpp)
target_include_directories(ip_mtu PRIVATE "${PROJECT_SOURCE_DIR}/include" "${PROJECT_SOURCE_DIR}/src")
wgc_configure_cpp_target(ip_mtu TEST)
target_link_libraries(ip_mtu PRIVATE "${WGC_ARCHIVE_PATH}" Threads::Threads)
add_dependencies(ip_mtu wireguard-client)
foreach(entry IN ITEMS socket connect getaddrinfo gethostbyname gethostbyname2)
  target_link_options(ip_dual_stack PRIVATE "LINKER:--wrap=${entry}")
  target_link_options(ip_mtu PRIVATE "LINKER:--wrap=${entry}")
endforeach()
target_link_options(ip_mtu PRIVATE "LINKER:--wrap=_ZN3wgc6Engine6submitENS_6PacketE"
  "LINKER:--wrap=_ZN3wgc8platform5Event4waitENS_8DeadlineERKNS0_12CancellationE")
if(WGC_INTEROP_LAB_BINARY)
  find_package(Python3 REQUIRED COMPONENTS Interpreter)
  foreach(case IN ITEMS 4-4-576-636 4-4-1280-1340 4-4-1420-1484
      6-4-1280-1340 6-4-1420-1484 4-6-1200-1280 4-6-1280-1360
      4-6-1420-1504 6-6-1280-1360 6-6-1408-1500 6-6-1420-1504)
    string(REPLACE "-" ";" parts "${case}")
    list(GET parts 0 inner)
    list(GET parts 1 outer)
    list(GET parts 2 mtu)
    list(GET parts 3 budget)
    add_test(NAME dual-stack-mtu-${case}
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/mtu_path.py"
        --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:ip_mtu>"
        --inner ${inner} --outer ${outer} --mtu ${mtu} --budget ${budget}
        --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(dual-stack-mtu-${case} PROPERTIES LABELS "dual-stack;mtu" TIMEOUT 40)
  endforeach()
  add_test(NAME dual-stack-mtu-padding-blackhole-6-6
    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/mtu_path.py"
      --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:ip_mtu>"
      --inner 6 --outer 6 --mtu 1420 --budget 1500 --mode blackhole
      --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
  set_tests_properties(dual-stack-mtu-padding-blackhole-6-6 PROPERTIES LABELS "dual-stack;mtu" TIMEOUT 40)
  foreach(outer IN ITEMS 4 6)
    if(outer EQUAL 4)
      set(budget 1340)
    else()
      set(budget 1360)
    endif()
    foreach(inner IN ITEMS 4 6)
      add_test(NAME dual-stack-mtu-blackhole-${inner}-${outer}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/mtu_path.py"
          --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:ip_mtu>"
          --inner ${inner} --outer ${outer} --mtu 1420 --budget ${budget} --mode blackhole
          --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
      set_tests_properties(dual-stack-mtu-blackhole-${inner}-${outer} PROPERTIES LABELS "dual-stack;mtu" TIMEOUT 40)
    endforeach()
  endforeach()
  foreach(outer IN ITEMS 4 6)
    foreach(inner IN ITEMS 4 6)
      add_test(NAME dual-stack-inner-${inner}-outer-${outer}
        COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
          --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:ip_dual_stack>"
          --inner ${inner} --outer ${outer} --profile dual --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
      set_tests_properties(dual-stack-inner-${inner}-outer-${outer} PROPERTIES LABELS dual-stack TIMEOUT 40)
    endforeach()
    add_test(NAME dual-stack-only6-outer-${outer}
      COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/independent.py"
        --lab "${WGC_INTEROP_LAB_BINARY}" --consumer "$<TARGET_FILE:ip_dual_stack>"
        --inner 6 --outer ${outer} --profile only --work-directory "${CMAKE_CURRENT_BINARY_DIR}")
    set_tests_properties(dual-stack-only6-outer-${outer} PROPERTIES LABELS dual-stack TIMEOUT 40)
  endforeach()
endif()
