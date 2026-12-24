# FOSSPcap user-mode components and host tests. SPDX-License-Identifier: BSD-3-Clause
#
# The kernel driver is built with MSBuild (driver/fosspcap.vcxproj) and wpcap.dll
# by configuring wpcap/libpcap as its own top-level project against the SDK
# installed from here; see .github/workflows/build.yml.

cmake_minimum_required(VERSION 3.20)
project(FOSSPcap VERSION 0.1.0 LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(FOSSPCAP_HOST_TESTS "Build and register the host unit tests" OFF)
option(FOSSPCAP_SANITIZE "Build host tests with AddressSanitizer and UBSan" ON)
option(FOSSPCAP_FUZZ "Build the libFuzzer target (needs clang)" OFF)

function(fp_set_warnings target)
    if(MSVC)
        target_compile_options(${target} PRIVATE /W4 /WX /utf-8)
    else()
        target_compile_options(${target} PRIVATE
            -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wsign-conversion
            -Wstrict-prototypes -Werror)
    endif()
endfunction()

# Sanitizers have to cover the core library as well as the tests, so they are
# set for the whole build. They are for host testing only.
if(FOSSPCAP_HOST_TESTS AND FOSSPCAP_SANITIZE AND NOT MSVC)
    add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all
                        -fno-omit-frame-pointer -g)
    add_link_options(-fsanitize=address,undefined)
    if(CMAKE_C_COMPILER_ID STREQUAL "GNU")
        # GCC links the sanitizer runtimes dynamically by default, and ASan then
        # refuses to start on systems that preload a library for every process
        # (/etc/ld.so.preload). Linked statically, it does not depend on load order.
        add_link_options(-static-libasan -static-libubsan)
    endif()
endif()

# Coverage feedback for libFuzzer has to include the code under test.
if(FOSSPCAP_FUZZ)
    add_compile_options(-fsanitize=fuzzer-no-link)
endif()

# Portable core, shared with the kernel driver.
add_library(fosspcap_core STATIC
    core/bpf.c
    core/bpf_validate.c
    core/capture.c
    core/hwfilter.c
    core/loopback.c
    core/record.c
    core/request.c
    core/ring.c
    core/send.c
    core/sendqueue.c)
target_include_directories(fosspcap_core PUBLIC core include)
fp_set_warnings(fosspcap_core)

if(WIN32)
    add_subdirectory(packetdll)
    add_subdirectory(compat)
endif()

if(FOSSPCAP_HOST_TESTS)
    enable_testing()
    add_subdirectory(tests/host)
endif()
