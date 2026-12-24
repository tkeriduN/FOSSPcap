# Host tests for core/. SPDX-License-Identifier: BSD-3-Clause

function(fp_add_test name)
    add_executable(${name} ${ARGN})
    target_link_libraries(${name} PRIVATE fosspcap_core)
    target_include_directories(${name} PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    fp_set_warnings(${name})
    add_test(NAME ${name} COMMAND ${name})
    # A hang would mean a filter program that does not terminate.
    set_tests_properties(${name} PROPERTIES TIMEOUT 300)
endfunction()

fp_add_test(test_bpf test_bpf.c)
fp_add_test(test_ring test_ring.c)
fp_add_test(test_capture test_capture.c)
fp_add_test(test_request test_request.c)
fp_add_test(test_send test_send.c)
fp_add_test(test_hwfilter test_hwfilter.c)
fp_add_test(test_loopback test_loopback.c)
fp_add_test(test_names test_names.c "${PROJECT_SOURCE_DIR}/packetdll/names.c")
target_include_directories(test_names PRIVATE "${PROJECT_SOURCE_DIR}/packetdll")

# The fuzz targets: with a built-in pseudo-random driver as a smoke test, and as
# real libFuzzer targets when the compiler has it.
foreach(_fp_fuzz fuzz_core fuzz_capture fuzz_send)
    set(_fp_src "${PROJECT_SOURCE_DIR}/tests/fuzz/${_fp_fuzz}.c")
    fp_add_test(${_fp_fuzz}_smoke "${_fp_src}")
    target_compile_definitions(${_fp_fuzz}_smoke PRIVATE FP_FUZZ_STANDALONE)
    if(FOSSPCAP_FUZZ)
        add_executable(${_fp_fuzz} "${_fp_src}")
        target_link_libraries(${_fp_fuzz} PRIVATE fosspcap_core)
        target_compile_options(${_fp_fuzz} PRIVATE -fsanitize=fuzzer)
        target_link_options(${_fp_fuzz} PRIVATE -fsanitize=fuzzer)
    endif()
endforeach()

# Differential test against the BPF interpreter of the pinned libpcap.
#
# Only bpf_filter.c is compiled, on its own, as the test oracle. It includes
# libpcap's internal config.h, which libpcap's own build normally generates; the
# two definitions below are all that this one file needs. Nothing from this
# build is shipped.
set(_fp_libpcap "${PROJECT_SOURCE_DIR}/wpcap/libpcap")
if(MSVC)
    message(STATUS "Differential BPF test: skipped (not set up for MSVC)")
elseif(NOT EXISTS "${_fp_libpcap}/bpf_filter.c")
    message(WARNING "Differential BPF test: skipped, wpcap/libpcap is missing "
                    "(run: git submodule update --init)")
else()
    include(CheckTypeSize)
    check_type_size(time_t FP_SIZEOF_TIME_T)
    set(_fp_oracle_dir "${CMAKE_CURRENT_BINARY_DIR}/libpcap_oracle")
    file(WRITE "${_fp_oracle_dir}/config.h"
        "/* Generated for the differential test only. */\n"
        "#define LIBPCAP_CONFIG_H\n"
        "#define SIZEOF_TIME_T ${FP_SIZEOF_TIME_T}\n")

    add_library(libpcap_bpf_oracle STATIC "${_fp_libpcap}/bpf_filter.c")
    target_include_directories(libpcap_bpf_oracle PRIVATE "${_fp_oracle_dir}" "${_fp_libpcap}")
    set_target_properties(libpcap_bpf_oracle PROPERTIES C_EXTENSIONS ON)
    target_compile_options(libpcap_bpf_oracle PRIVATE -w)

    fp_add_test(test_bpf_diff test_bpf_diff.c)
    target_link_libraries(test_bpf_diff PRIVATE libpcap_bpf_oracle)
    target_include_directories(test_bpf_diff PRIVATE "${_fp_libpcap}")
    # <pcap/bpf.h> needs the BSD type names, and bpf_filter() is marked
    # deprecated in favour of pcap_offline_filter(), which needs all of libpcap.
    set_target_properties(test_bpf_diff PROPERTIES C_EXTENSIONS ON)
    target_compile_options(test_bpf_diff PRIVATE -Wno-deprecated-declarations)
endif()
