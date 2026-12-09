/*
 * FOSSPcap version numbers.
 *
 * This file is included by C sources, by resource scripts and by libpcap's
 * pcap-npf.c (as "../../version.h"), so it must contain nothing but
 * preprocessor definitions.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 */
#ifndef FOSSPCAP_VERSION_H
#define FOSSPCAP_VERSION_H

#define FOSSPCAP_VERSION_MAJOR 0
#define FOSSPCAP_VERSION_MINOR 1
#define FOSSPCAP_VERSION_PATCH 0
#define FOSSPCAP_VERSION_STRING "0.1.0"

/*
 * libpcap builds pcap_lib_version() from these two macros:
 *   WINPCAP_PRODUCT_NAME " version " WINPCAP_VER_STRING ", based on libpcap ..."
 * PacketGetVersion() must return exactly WINPCAP_VER_STRING.
 *
 * The product name states what the library is and which API it provides. It
 * must not begin with "WinPcap" (Wireshark treats that as unsupported) and it
 * deliberately does not begin with "Npcap", because this is not Npcap.
 */
#define WINPCAP_PRODUCT_NAME "FOSSPcap (Npcap-compatible)"
#define WINPCAP_VER_STRING FOSSPCAP_VERSION_STRING

#endif /* FOSSPCAP_VERSION_H */
