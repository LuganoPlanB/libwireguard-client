cmake_minimum_required(VERSION 3.20)
project(wgc_platform_contract LANGUAGES C CXX)
include(CTest)
include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/Portability.cmake")
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
find_program(WGC_CCACHE ccache)
if(WGC_CCACHE)
  foreach(language IN ITEMS C CXX)
    if(NOT DEFINED CMAKE_${language}_COMPILER_LAUNCHER)
      set(CMAKE_${language}_COMPILER_LAUNCHER "${WGC_CCACHE}")
    endif()
  endforeach()
endif()
wgc_select_backend(WGC_SELECTED_BACKEND)

get_filename_component(WGC_ROOT "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
set(WGC_TEST_FILES values.cpp fake_runtime.cpp fake_contract.cpp shared_contract.cpp
  network_guard.cpp network_guard_test.cpp fake_control.hpp contract_cases.hpp network_guard.hpp)
foreach(file IN LISTS WGC_TEST_FILES)
  wgc_register_files(TEST "${CMAKE_CURRENT_LIST_DIR}/${file}")
endforeach()
# Explicit registration; each header is the first and only project include.
set(WGC_PRIVATE_INTERFACES types config policy packet engine owner tunnel runtime)
foreach(interface IN LISTS WGC_PRIVATE_INTERFACES)
  set(source "${CMAKE_CURRENT_BINARY_DIR}/isolate_${interface}.cpp")
  file(WRITE "${source}" "#include \"internal/${interface}.hpp\"\nint main() { return 0; }\n")
  add_executable(interface_${interface} "${source}")
  wgc_register_files(COMMON "${WGC_ROOT}/src/internal/${interface}.hpp")
  target_include_directories(interface_${interface} PRIVATE "${WGC_ROOT}/src")
  wgc_configure_cpp_target(interface_${interface} TEST)
  add_test(NAME portability-interface-${interface} COMMAND interface_${interface})
  set_tests_properties(portability-interface-${interface} PROPERTIES LABELS portability TIMEOUT 5)
endforeach()

add_executable(interface_values values.cpp)
target_include_directories(interface_values PRIVATE "${WGC_ROOT}/src")
wgc_configure_cpp_target(interface_values TEST)
add_test(NAME portability-value-contract COMMAND interface_values)
set_tests_properties(portability-value-contract PROPERTIES LABELS portability TIMEOUT 5)

if(BUILD_TESTING)
  find_package(Threads REQUIRED)
  wgc_test_backend(wgc_test_fake_runtime fake_runtime.cpp)
  target_link_libraries(wgc_test_fake_runtime PRIVATE Threads::Threads)
  add_executable(runtime_contract fake_contract.cpp shared_contract.cpp network_guard.cpp)
  target_link_libraries(runtime_contract PRIVATE wgc_test_fake_runtime Threads::Threads)
  add_executable(network_guard_test network_guard_test.cpp network_guard.cpp)
  foreach(target IN ITEMS wgc_test_fake_runtime runtime_contract network_guard_test)
    target_include_directories(${target} PRIVATE "${WGC_ROOT}/src")
    if(NOT target STREQUAL "wgc_test_fake_runtime")
      wgc_configure_cpp_target(${target} TEST)
    endif()
  endforeach()
  set(WGC_GUARDED_APIS socket socketpair connect bind listen accept accept4
    send sendto sendmsg sendmmsg recv recvfrom recvmsg recvmmsg getaddrinfo
    gethostbyname gethostbyname2 syscall)
  foreach(api IN LISTS WGC_GUARDED_APIS)
    target_link_options(runtime_contract PRIVATE "LINKER:--wrap=${api}")
    target_link_options(network_guard_test PRIVATE "LINKER:--wrap=${api}")
  endforeach()
  set(WGC_RUNTIME_CASES clock-owner thread-join scoped-lock wake-before-wait
    cancel-before-wait udp-invalid-lengths virtual-clock signal-during-wait
    cancel-during-event cancel-during-udp cancel-multiple-waits deadline-expiry mutex-contention
    scripted-datagrams short-buffer invalid-receive-lengths socket-lifetimes failed-initialization)
  foreach(case IN LISTS WGC_RUNTIME_CASES)
    add_test(NAME portability-runtime-${case} COMMAND runtime_contract "${case}")
    set_tests_properties(portability-runtime-${case} PROPERTIES LABELS portability TIMEOUT 10)
  endforeach()
  add_test(NAME portability-network-guard COMMAND network_guard_test)
  add_test(NAME portability-fake-imports COMMAND "${CMAKE_COMMAND}"
    "-DNM=${CMAKE_NM}" "-DARCHIVE=$<TARGET_FILE:wgc_test_fake_runtime>"
    -P "${CMAKE_CURRENT_LIST_DIR}/CheckFakeImports.cmake")
  set_tests_properties(portability-network-guard portability-fake-imports
    PROPERTIES LABELS portability TIMEOUT 5)
endif()

# A concrete common object makes import checks execute before production .cpp
# implementations exist. It only uses the real private value interface.
set(probe "${CMAKE_CURRENT_BINARY_DIR}/common_contract.cpp")
file(WRITE "${probe}" "#include \"${WGC_ROOT}/src/internal/types.hpp\"\nint wgc_portability_probe() { return static_cast<int>(wgc::Endpoint{}.port); }\n")
wgc_common_objects(common_contract "${probe}")
wgc_add_boundary_checks(portability ROOTS "${WGC_ROOT}/src" "${CMAKE_CURRENT_LIST_DIR}"
  COMMON_OBJECTS common_contract)

if(BUILD_TESTING)
  set(WGC_BOUNDARY_CASES clean host-independent unsupported-system unsupported-architecture
    unsupported-pointer compiled-abi native-include windows-include native-conditional native-type adapter-native-include
    resolver-import adapter-resolver-import posix-import windows-import unregistered-source two-backends
    two-native-backends raw-two-backends conditional-backends missing-backend production-test-backend
    leaked-settings language-override vendor-language-override gnu-extension archive-test-object)
  foreach(case IN LISTS WGC_BOUNDARY_CASES)
    add_test(NAME portability-boundary-${case} COMMAND "${CMAKE_COMMAND}"
      "-DCASE=${case}" "-DFIXTURE=${CMAKE_CURRENT_LIST_DIR}/boundary_fixture"
      "-DBINARY=${CMAKE_CURRENT_BINARY_DIR}/boundary-${case}"
      "-DMODULE=${WGC_ROOT}/cmake/Portability.cmake"
      "-DC_COMPILER=${CMAKE_C_COMPILER}" "-DCXX_COMPILER=${CMAKE_CXX_COMPILER}"
      "-DCXX_FLAGS=${CMAKE_CXX_FLAGS}" "-DMODE=${CMAKE_BUILD_TYPE}"
      "-DCTEST=${CMAKE_CTEST_COMMAND}"
      -P "${CMAKE_CURRENT_LIST_DIR}/RunBoundaryFixture.cmake")
    set_tests_properties(portability-boundary-${case} PROPERTIES LABELS portability TIMEOUT 40)
  endforeach()
endif()
