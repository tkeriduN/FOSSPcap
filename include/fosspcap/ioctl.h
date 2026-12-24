/*
 * Interface between Packet.dll and the FOSSPcap driver.
 *
 * This is private to FOSSPcap: applications use Packet.dll or, better,
 * wpcap.dll. The DLL and the driver compare FP_ABI_VERSION, which must be
 * incremented whenever anything in this file changes incompatibly.
 *
 * A client opens the control device, selects an adapter with
 * FP_IOCTL_BIND, configures the handle and then reads packets with ReadFile().
 * A read returns whole records (see core/record.h) and never waits: the client
 * waits on the event it registered with FP_IOCTL_SET_EVENT.
 *
 * Each WriteFile() sends one Ethernet frame, given without its FCS. The driver
 * has copied the frame when the write returns, but it may not have been sent yet.
 *
 * One adapter stands for the traffic inside the computer. Its packets, captured
 * or sent, are IP packets with four bytes in front of them, see core/loopback.h.
 *
 * Every structure has the same layout in 32-bit and 64-bit processes: only
 * fixed-width members, naturally aligned, and no pointers.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_IOCTL_H
#define FOSSPCAP_IOCTL_H

#include "fp_port.h"

#define FP_ABI_VERSION 3u

/* Names of the control device in the kernel, and as opened by Packet.dll. */
#define FP_DEVICE_NAME  L"\\Device\\FOSSPcap"
#define FP_DEVICE_LINK  L"\\DosDevices\\FOSSPcap"
#define FP_DEVICE_WIN32 L"\\\\.\\Global\\FOSSPcap"

/*
 * The same encoding as CTL_CODE() in the Windows headers, spelled out so that
 * this file can be used in host tests. The device type is in the range left to
 * vendors, the method is METHOD_BUFFERED.
 */
#define FP_DEVICE_TYPE 0x8f05u
#define FP_ACCESS_ANY  0u /* FILE_ANY_ACCESS */
#define FP_ACCESS_READ 1u /* FILE_READ_DATA */
#define FP_CTL(function, access) \
    ((FP_DEVICE_TYPE << 16) | ((access) << 14) | ((function) << 2))

#define FP_IOCTL_GET_VERSION     FP_CTL(0x800u, FP_ACCESS_ANY)  /* out: fp_version_info */
#define FP_IOCTL_LIST_ADAPTERS   FP_CTL(0x801u, FP_ACCESS_READ) /* out: fp_adapter_list */
#define FP_IOCTL_BIND            FP_CTL(0x802u, FP_ACCESS_READ) /* in: fp_bind_req, out: fp_adapter_info */
#define FP_IOCTL_SET_BPF         FP_CTL(0x803u, FP_ACCESS_READ) /* in: BPF instructions */
#define FP_IOCTL_SET_BUFFER      FP_CTL(0x804u, FP_ACCESS_READ) /* in: fp_u32_req, bytes */
#define FP_IOCTL_SET_MIN_TO_COPY FP_CTL(0x805u, FP_ACCESS_READ) /* in: fp_u32_req, bytes */
#define FP_IOCTL_SET_EVENT       FP_CTL(0x806u, FP_ACCESS_READ) /* in: fp_event_req */
#define FP_IOCTL_GET_STATS       FP_CTL(0x807u, FP_ACCESS_READ) /* out: fp_stats */
#define FP_IOCTL_SET_LOOPBACK    FP_CTL(0x808u, FP_ACCESS_READ) /* in: fp_u32_req, FP_LOOPBACK_* */
#define FP_IOCTL_SET_PROMISCUOUS FP_CTL(0x809u, FP_ACCESS_READ) /* in: fp_u32_req, 0 or 1 */

/* Whether a handle captures the frames that it sends itself; it does by default. */
#define FP_LOOPBACK_OFF 0u
#define FP_LOOPBACK_ON  1u

/* The adapter for traffic inside the computer: its GUID, as an initialiser, and medium. */
#define FP_LOOP_ADAPTER_GUID \
    { 0x6a6855c5, 0x465e, 0x4a3f, { 0xb2, 0x88, 0xaf, 0x40, 0x88, 0xec, 0x4d, 0x60 } }
#define FP_MEDIUM_NULL (-1)

/* Largest capture buffer that one handle may ask for. */
#define FP_MAX_BUFFER_SIZE 0x10000000u /* 256 MiB */

typedef struct fp_version_info {
    uint32_t abi; /* FP_ABI_VERSION of the driver */
    uint32_t major;
    uint32_t minor;
    uint32_t patch;
} fp_version_info;

/* One network adapter that can be captured on. */
typedef struct fp_adapter_info {
    uint8_t  guid[16]; /* interface GUID, in the memory layout of GUID */
    uint64_t luid;     /* NET_LUID value */
    uint32_t if_index;
    int32_t  medium;   /* NDIS_MEDIUM value */
} fp_adapter_info;

/*
 * Followed by 'count' fp_adapter_info. 'total' is the number of adapters that
 * exist; if it is larger than 'count' the output buffer was too small.
 */
typedef struct fp_adapter_list {
    uint32_t total;
    uint32_t count;
} fp_adapter_list;

typedef struct fp_bind_req {
    uint8_t guid[16];
} fp_bind_req;

typedef struct fp_u32_req {
    uint32_t value;
} fp_u32_req;

/* A HANDLE of the calling process to a manual-reset event, zero-extended. */
typedef struct fp_event_req {
    uint64_t handle;
} fp_event_req;

typedef struct fp_stats {
    uint32_t received;   /* packets seen, whether or not they passed the filter */
    uint32_t dropped;    /* packets that passed the filter but were not stored */
    uint32_t if_dropped; /* always 0 */
    uint32_t captured;   /* packets stored in the buffer */
} fp_stats;

FP_STATIC_ASSERT(sizeof(fp_version_info) == 16, ioctl_version_size);
FP_STATIC_ASSERT(sizeof(fp_adapter_info) == 32, ioctl_adapter_size);
FP_STATIC_ASSERT(sizeof(fp_adapter_list) == 8, ioctl_adapter_list_size);
FP_STATIC_ASSERT(sizeof(fp_bind_req) == 16, ioctl_bind_size);
FP_STATIC_ASSERT(sizeof(fp_u32_req) == 4, ioctl_u32_size);
FP_STATIC_ASSERT(sizeof(fp_event_req) == 8, ioctl_event_size);
FP_STATIC_ASSERT(sizeof(fp_stats) == 16, ioctl_stats_size);

#endif /* FOSSPCAP_IOCTL_H */
