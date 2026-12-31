# The optional "npcap" compatibility service. SPDX-License-Identifier: BSD-3-Clause

add_executable(fosspcap-compat npcapsvc.c)
fp_set_warnings(fosspcap-compat)
set_target_properties(fosspcap-compat PROPERTIES
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
target_link_libraries(fosspcap-compat PRIVATE advapi32)
install(TARGETS fosspcap-compat RUNTIME DESTINATION Bin)
