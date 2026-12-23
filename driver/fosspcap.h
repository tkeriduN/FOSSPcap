/*
 * FOSSPcap NDIS lightweight filter driver - shared declarations.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_DRIVER_H
#define FOSSPCAP_DRIVER_H

#include <ndis.h>

#include "capture.h"
#include "request.h"
#include "send.h"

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

/*
 * Locks, in the order in which they may be acquired:
 *
 *   1. FP_OPEN.RequestLock serialises control requests and reads on one handle
 *   2. g_FpModulesLock     the list of modules and every FP_OPEN.Module
 *   3. FP_MODULE.OpensLock the list of handles bound to a module
 *   4. FP_OPEN.Lock        the capture state of one handle
 *
 * FP_MODULE.SendLock may be acquired with 2 held, and nothing is acquired under
 * it. Capturing takes only 3 (shared) and 4. It holds 3 for as long as it uses
 * a handle, so once a handle has been unlinked under 3 (exclusive) no packet
 * can reach it and it may be freed. No reference counts are needed.
 */

/* State of one filter module, i.e. one attachment to a network adapter. */
typedef enum _FP_MODULE_STATE {
    FpModulePaused = 0,
    FpModuleRunning
} FP_MODULE_STATE;

typedef struct _FP_MODULE {
    LIST_ENTRY    Link;         /* in g_FpModules, under g_FpModulesLock */
    NDIS_HANDLE   FilterHandle;
    volatile LONG State;        /* FP_MODULE_STATE */
    NDIS_MEDIUM   MediaType;
    NET_IFINDEX   BaseMiniportIfIndex;
    NET_LUID      BaseMiniportNetLuid;
    GUID          Guid;         /* interface GUID of the adapter */
    BOOLEAN       HasGuid;      /* without it the adapter cannot be selected */
    EX_SPIN_LOCK  OpensLock;
    LIST_ENTRY    Opens;        /* FP_OPEN.Link, under OpensLock */
    volatile LONG OpenCount;    /* lets the data path skip an empty list */
    NDIS_HANDLE   SendPool;     /* NET_BUFFER_LISTs for frames that we send */
    KSPIN_LOCK    SendLock;     /* protects Mtu and SendGate */
    ULONG         Mtu;
    fp_gate       SendGate;     /* sends in progress */
    KEVENT        SendIdle;     /* set when a closed SendGate becomes idle */
} FP_MODULE, *PFP_MODULE;

/* One handle to the control device. */
typedef struct _FP_OPEN {
    LIST_ENTRY   Link;        /* in Module->Opens */
    PFP_MODULE   Module;      /* NULL before binding and after the adapter went away */
    EX_PUSH_LOCK RequestLock;
    BOOLEAN      Bound;       /* has been bound, under RequestLock */
    KSPIN_LOCK   Lock;        /* protects everything below */
    fp_capture   Capture;
    PKEVENT      Event;       /* wakes the reader; may be NULL */
    BOOLEAN      Removed;     /* the adapter went away */
    BOOLEAN      SkipOwn;     /* do not capture what this handle sends */
} FP_OPEN, *PFP_OPEN;

extern NDIS_HANDLE g_FpFilterDriver;
extern LIST_ENTRY  g_FpModules;
extern KSPIN_LOCK  g_FpModulesLock;

/* driver.c: zeroed, non-executable, nonpaged memory. */
_IRQL_requires_max_(DISPATCH_LEVEL)
PVOID FpAllocate(_In_ SIZE_T Size);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpFree(_In_opt_ PVOID Memory);

/* device.c: the control device. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpDeviceCreate(VOID);

_IRQL_requires_(PASSIVE_LEVEL)
VOID FpDeviceDelete(VOID);

/* open.c: handles. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenCreate(_Outptr_ PFP_OPEN *Open);

_IRQL_requires_max_(APC_LEVEL)
VOID FpOpenUnbind(_Inout_ PFP_OPEN Open);

_IRQL_requires_max_(APC_LEVEL)
VOID FpOpenFree(_In_ PFP_OPEN Open);

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenRead(_Inout_ PFP_OPEN Open,
                    _Out_writes_bytes_to_(Length, *BytesRead) PUCHAR Buffer,
                    _In_ ULONG Length,
                    _Out_ PULONG BytesRead);

_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenControl(_Inout_ PFP_OPEN Open,
                       _In_ ULONG Code,
                       _Inout_opt_ PVOID Buffer,
                       _In_ ULONG InputLength,
                       _In_ ULONG OutputLength,
                       _In_ KPROCESSOR_MODE RequestorMode,
                       _Out_ PULONG BytesReturned);

/* Unlinks a module from the global list and every handle from the module. */
_IRQL_requires_max_(APC_LEVEL)
VOID FpModuleRemove(_Inout_ PFP_MODULE Module);

/* recv.c: the data path. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpCapture(_In_ PFP_MODULE Module,
               _In_opt_ PNET_BUFFER_LIST NetBufferLists,
               _In_ BOOLEAN Receive,
               _In_opt_ const FP_OPEN *Sender);

FILTER_SEND_NET_BUFFER_LISTS    FpSendNetBufferLists;
FILTER_RECEIVE_NET_BUFFER_LISTS FpReceiveNetBufferLists;

/* inject.c: sending. */
_IRQL_requires_(PASSIVE_LEVEL)
NDIS_STATUS FpSendInit(_Inout_ PFP_MODULE Module);

_IRQL_requires_(PASSIVE_LEVEL)
VOID FpSendCleanup(_Inout_ PFP_MODULE Module);

/* Allows sending; the attributes are those NDIS gives when it restarts a module. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpSendStart(_Inout_ PFP_MODULE Module, _In_opt_ PNDIS_RESTART_ATTRIBUTES Attributes);

/* Stops sending and waits until nothing is in progress. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpSendStop(_Inout_ PFP_MODULE Module);

/* Sends one frame. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenWrite(_In_ PFP_OPEN Open, _In_reads_bytes_(Length) const UCHAR *Data, _In_ ULONG Length);

FILTER_SEND_NET_BUFFER_LISTS_COMPLETE FpSendNetBufferListsComplete;

#endif /* FOSSPCAP_DRIVER_H */
