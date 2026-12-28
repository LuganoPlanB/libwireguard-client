# SPDX-FileCopyrightText: Copyright (C) 2026-2027 Denis Roio, Plan B foundation
# SPDX-License-Identifier: GPL-3.0-or-later

cmake_minimum_required(VERSION 3.20)
project(relocated_consumer LANGUAGES C CXX)
find_package(WireGuardClient 0.1 CONFIG REQUIRED)
get_target_property(features WireGuardClient::Client INTERFACE_COMPILE_FEATURES)
if(features)
  message(FATAL_ERROR "Implementation language requirements leaked: ${features}")
endif()
add_executable(consumer_c c17.c)
set_target_properties(consumer_c PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
add_executable(consumer_cpp main.cpp network.cpp)
set_target_properties(consumer_cpp PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED YES CXX_EXTENSIONS OFF)
foreach(target IN ITEMS consumer_c consumer_cpp)
  target_link_libraries(${target} PRIVATE WireGuardClient::Client)
  target_compile_options(${target} PRIVATE -Wall -Wextra -Werror -pedantic-errors)
  target_link_options(${target} PRIVATE "LINKER:-Map=${CMAKE_CURRENT_BINARY_DIR}/${target}.map")
endforeach()
