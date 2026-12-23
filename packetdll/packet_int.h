/*
 * Internal declarations of Packet.dll.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_PACKET_INT_H
#define FOSSPCAP_PACKET_INT_H

#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <ntddndis.h>

#include "Packet32.h"
#include "fosspcap/ioctl.h"

/* What an LPADAPTER of this library points to. */
typedef struct fp_adapter {
    ADAPTER         pub; /* must be first */
    fp_adapter_info info;
} fp_adapter;

/*
 * Opens the control device and checks that the driver speaks the same version
 * of the interface. Returns INVALID_HANDLE_VALUE and sets the last error on
 * failure.
 */
HANDLE fp_device_open(void);

/* A device control request; sets the last error on failure. */
BOOL fp_device_control(HANDLE device, DWORD code, const void *in, DWORD in_len,
                       void *out, DWORD out_len, DWORD *returned);

/* Answers an OID query for an adapter from what the system knows about it. */
BOOLEAN fp_oid_query(const fp_adapter_info *info, PPACKET_OID_DATA oid);

/* Receive link speed in bits per second, 0 if unknown. */
ULONGLONG fp_link_speed(const fp_adapter_info *info);

#endif /* FOSSPCAP_PACKET_INT_H */
