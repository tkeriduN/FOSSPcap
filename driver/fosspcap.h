/*
 * FOSSPcap NDIS lightweight filter driver - shared declarations.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_DRIVER_H
#define FOSSPCAP_DRIVER_H

#include <ndis.h>

/* Shows up as "FPcp" in pool tools. */
#define FP_POOL_TAG 'pcPF'

/*
 * These three strings must match driver/fosspcap.inf: FriendlyName is the
 * component description, UniqueName is NetCfgInstanceId and ServiceName is the
 * AddService name.
 */
#define FP_FILTER_FRIENDLY_NAME L"FOSSPcap Packet Capture Filter"
#define FP_FILTER_UNIQUE_NAME   L"{E06B9A78-E24F-41A5-8C86-908362D4FAB2}"
#define FP_FILTER_SERVICE_NAME  L"fosspcap"

/* State of one filter module, i.e. one attachment to a network adapter. */
typedef enum _FP_MODULE_STATE {
    FpModulePaused = 0,
    FpModuleRunning
} FP_MODULE_STATE;

typedef struct _FP_MODULE {
    LIST_ENTRY      Link;            /* in g_FpModules, under g_FpModulesLock */
    NDIS_HANDLE     FilterHandle;
    FP_MODULE_STATE State;
    NDIS_MEDIUM     MediaType;
    NET_IFINDEX     BaseMiniportIfIndex;
    NET_LUID        BaseMiniportNetLuid;
} FP_MODULE, *PFP_MODULE;

#endif /* FOSSPCAP_DRIVER_H */
