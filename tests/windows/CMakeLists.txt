# Programs that test an installed driver. Configured as a project of its own,
# after wpcap.dll has been built. SPDX-License-Identifier: BSD-3-Clause
#
#   WPCAP_LIB   path of wpcap.lib

cmake_minimum_required(VERSION 3.20)
project(FOSSPcapWindowsTests LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

if(NOT WPCAP_LIB)
    message(FATAL_ERROR "Set WPCAP_LIB to the path of wpcap.lib")
endif()
get_filename_component(_root "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

add_executable(fptest fptest.c)
target_include_directories(fptest SYSTEM PRIVATE "${_root}/wpcap/libpcap")
target_include_directories(fptest PRIVATE "${_root}/include")
target_link_libraries(fptest PRIVATE "${WPCAP_LIB}" iphlpapi ws2_32)

add_executable(looptest looptest.c)
target_include_directories(looptest SYSTEM PRIVATE "${_root}/wpcap/libpcap")
target_include_directories(looptest PRIVATE "${_root}/include")
target_link_libraries(looptest PRIVATE "${WPCAP_LIB}" ws2_32)

add_executable(fuzz_ioctl fuzz_ioctl.c)
target_include_directories(fuzz_ioctl PRIVATE "${_root}/include" "${_root}/core")
target_link_libraries(fuzz_ioctl PRIVATE ole32)

foreach(_target fptest looptest fuzz_ioctl)
    target_compile_options(${_target} PRIVATE /W4 /WX /utf-8)
endforeach()
