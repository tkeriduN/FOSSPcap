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
#include "hwfilter.h"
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
 *      (wfp.c has a lock of its own that comes between 1 and 2)
 *   2. g_FpModulesLock     the list of modules and every FP_OPEN.Module
 *   3. FP_MODULE.OpensLock the list of handles bound to a module
 *   4. FP_OPEN.Lock        the capture state of one handle
 *
 * FP_GUARD.Lock may be acquired with 2 held. Nothing is acquired under it or
 * under FP_MODULE.OidLock. Capturing takes only 3 (shared) and 4. It holds 3
 * for as long as it uses a handle, so once a handle has been unlinked under 3
 * (exclusive) no packet can reach it and it may be freed. No reference counts
 * are needed.
 *
 * NDIS waits for guards and for whoever changes the packet filter. A thread is
 * in a critical region while it holds either, or else suspending it from user
 * mode would hang the network.
 */

/* Counts what uses a module, and waits for it to end. */
typedef struct _FP_GUARD {
    KSPIN_LOCK Lock;
    fp_gate    Gate;
    KEVENT     Idle; /* set when a closed gate becomes idle */
} FP_GUARD, *PFP_GUARD;

/* An OID request of our own. */
typedef struct _FP_OID {
    NDIS_OID_REQUEST Request;
    KEVENT           Done;
    NDIS_STATUS      Status;
    ULONG            Value;
} FP_OID, *PFP_OID;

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
    FP_GUARD      SendGuard;    /* sends in progress; closed while paused */
    volatile ULONG Mtu;
    UCHAR         Mac[6];
    BOOLEAN       CanSift;      /* 'Mac' is all the adapter receives for */
    volatile LONG Sift;         /* keep packets for others from the drivers above */

    /* OID requests, see oid.c. */
    FP_GUARD      OidGuard;     /* our own requests in progress; closed at detach */
    KSPIN_LOCK    OidLock;      /* protects the next five */
    BOOLEAN       FilterBusy;   /* the packet filter is being changed */
    KEVENT        FilterFree;   /* set while FilterBusy is FALSE */
    PNDIS_OID_REQUEST FilterQueued;
    PNDIS_OID_REQUEST OidPending; /* clone of a request from above */
    BOOLEAN       OidPendingIsFilter;
    fp_hwfilter   HwFilter;     /* belongs to whoever has set FilterBusy */
    ULONG         FilterValue;  /* likewise */
    FP_OID        OwnOid;       /* likewise */
} FP_MODULE, *PFP_MODULE;

/* One handle to the control device. */
typedef struct _FP_OPEN {
    LIST_ENTRY   Link;        /* in Module->Opens */
    PFP_MODULE   Module;      /* NULL before binding and after the adapter went away */
    EX_PUSH_LOCK RequestLock;
    LONG64       Number;      /* never used again for another handle, never 0 */
    BOOLEAN      Bound;       /* has been bound, under RequestLock */
    BOOLEAN      Closed;      /* no more control requests, under RequestLock */
    KSPIN_LOCK   Lock;        /* protects everything below */
    fp_capture   Capture;
    PKEVENT      Event;       /* wakes the reader; may be NULL */
    BOOLEAN      Removed;     /* the adapter went away */
    BOOLEAN      SkipOwn;     /* do not capture what this handle sends */
    BOOLEAN      Promiscuous; /* wants packets for others; written under both locks */
} FP_OPEN, *PFP_OPEN;

extern NDIS_HANDLE g_FpFilterDriver;
extern LIST_ENTRY  g_FpModules;
extern KSPIN_LOCK  g_FpModulesLock;
extern PDEVICE_OBJECT g_FpDevice;   /* the control device */
extern FP_MODULE   g_FpLoopback;    /* traffic inside the computer; not attached to NDIS */

/* driver.c: zeroed, non-executable, nonpaged memory. */
_IRQL_requires_max_(DISPATCH_LEVEL)
PVOID FpAllocate(_In_ SIZE_T Size);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpFree(_In_opt_ PVOID Memory);

/* guard.c. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpGuardInit(_Out_ PFP_GUARD Guard, _In_ ULONG Max);

_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpGuardOpen(_Inout_ PFP_GUARD Guard);

/* Lets nobody in any more, and waits for the others to leave. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpGuardClose(_Inout_ PFP_GUARD Guard);

_IRQL_requires_max_(DISPATCH_LEVEL)
fp_gate_result FpGuardEnter(_Inout_ PFP_GUARD Guard);

/* One more count for somebody who is in. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpGuardHold(_Inout_ PFP_GUARD Guard);

/* What the guard protects must not be used after this. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpGuardLeave(_Inout_ PFP_GUARD Guard, _In_ ULONG Count);

/* device.c: the control device. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpDeviceCreate(VOID);

_IRQL_requires_(PASSIVE_LEVEL)
VOID FpDeviceDelete(VOID);

/* open.c: handles. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenCreate(_Outptr_ PFP_OPEN *Open);

_IRQL_requires_(PASSIVE_LEVEL)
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

/*
 * recv.c: the data path. Sender is the number of the handle that sends the
 * packets, or 0 if they are not ours.
 */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpCapture(_In_ PFP_MODULE Module,
               _In_opt_ PNET_BUFFER_LIST NetBufferLists,
               _In_ BOOLEAN Receive,
               _In_ LONG64 Sender);

/* The packets start with an IP header, and are captured with 'Family' in front of it. */
_IRQL_requires_max_(DISPATCH_LEVEL)
VOID FpCaptureLoopback(_In_ PNET_BUFFER_LIST NetBufferList, _In_ UINT32 Family, _In_ LONG64 Sender);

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

/* Sends one frame. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenWrite(_In_ PFP_OPEN Open, _In_reads_bytes_(Length) const UCHAR *Data, _In_ ULONG Length);

FILTER_SEND_NET_BUFFER_LISTS_COMPLETE FpSendNetBufferListsComplete;

/* wfp.c: traffic inside the computer. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpLoopbackInit(VOID);

_IRQL_requires_(PASSIVE_LEVEL)
VOID FpLoopbackDelete(VOID);

/* A handle is about to be bound to g_FpLoopback, or no longer is. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpLoopbackAddUser(VOID);

_IRQL_requires_(PASSIVE_LEVEL)
VOID FpLoopbackRemoveUser(VOID);

/* Sends one packet. The caller is in the SendGuard, and this takes care of leaving it. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpLoopbackSend(_In_ PFP_OPEN Open, _In_reads_bytes_(Length) const UCHAR *Data, _In_ ULONG Length);

/* oid.c: OID requests and promiscuous mode. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpOidInit(_Inout_ PFP_MODULE Module, _In_ const NDIS_FILTER_ATTACH_PARAMETERS *AttachParameters);

/*
 * Lets promiscuous mode take effect or not. It is off while the module is
 * paused, so that the adapter is as we found it when the module is detached.
 */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpOidSetActive(_Inout_ PFP_MODULE Module, _In_ BOOLEAN Active);

/* Waits for our own requests. */
_IRQL_requires_(PASSIVE_LEVEL)
VOID FpOidStop(_Inout_ PFP_MODULE Module);

/* The caller holds Open->RequestLock. Turning it off fails only without an adapter. */
_IRQL_requires_(PASSIVE_LEVEL)
NTSTATUS FpOpenSetPromiscuous(_Inout_ PFP_OPEN Open, _In_ BOOLEAN Enable);

FILTER_OID_REQUEST          FpOidRequest;
FILTER_OID_REQUEST_COMPLETE FpOidRequestComplete;
FILTER_CANCEL_OID_REQUEST   FpCancelOidRequest;

#endif /* FOSSPCAP_DRIVER_H */
