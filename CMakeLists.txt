# FOSSPcap user-mode components. SPDX-License-Identifier: BSD-3-Clause
#
# The kernel driver is built with MSBuild (driver/fosspcap.vcxproj) and wpcap.dll
# by configuring wpcap/libpcap as its own top-level project against the SDK
# installed from here; see .github/workflows/build.yml.

cmake_minimum_required(VERSION 3.20)
project(FOSSPcap VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(WIN32)
    add_subdirectory(packetdll)
endif()
