# Packet.dll. SPDX-License-Identifier: BSD-3-Clause

add_library(Packet SHARED packet_stub.c Packet.def)
target_include_directories(Packet PRIVATE
    "${PROJECT_SOURCE_DIR}/include"
    "${PROJECT_SOURCE_DIR}")
target_link_libraries(Packet PRIVATE ws2_32)
set_target_properties(Packet PROPERTIES
    OUTPUT_NAME Packet
    PREFIX "")
if(MSVC)
    target_compile_options(Packet PRIVATE /W4 /WX /utf-8)
endif()

# Lay the SDK out the way libpcap's FindPacket.cmake expects:
#   <prefix>/Include/Packet32.h
#   <prefix>/Lib/<platform>/Packet.lib   (Lib/ itself for 32-bit x86)
if(CMAKE_GENERATOR_PLATFORM AND NOT CMAKE_GENERATOR_PLATFORM STREQUAL "Win32")
    set(_fp_libdir "Lib/${CMAKE_GENERATOR_PLATFORM}")
else()
    set(_fp_libdir "Lib")
endif()
install(TARGETS Packet
    RUNTIME DESTINATION "${_fp_libdir}"
    ARCHIVE DESTINATION "${_fp_libdir}")
install(FILES "${PROJECT_SOURCE_DIR}/include/Packet32.h" DESTINATION Include)
