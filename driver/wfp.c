/*
 * Traffic inside the computer: to 127.0.0.1, ::1 and the computer's own
 * addresses. It never reaches a network adapter, so an NDIS filter cannot see
 * it. The Windows Filtering Platform (WFP) shows it to this driver instead, and
 * lets it send packets there.
 *
 * To the rest of the driver this is one more module, g_FpLoopback, which is
 * always there. What WFP needs is set up when the first handle is bound to it.
 * The filters exist only while there are such handles, so that nobody else
 * pays for them.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"
#include "loopback.h"

#include <initguid.h>

#pragma warning(push)
#pragma warning(disable : 4201) /* unnamed structures and unions */
#include <fwpsk.h>
#include <fwpmk.h>
#pragma warning(pop)

#include <netioapi.h>

/* Our objects in WFP. */
DEFINE_GUID(FP_WFP_SUBLAYER, 0xf9c08e6b, 0x178c, 0x4c92, 0xa2, 0xa8, 0xb6, 0xcb, 0xb5, 0x7d, 0x9f, 0x12);
DEFINE_GUID(FP_WFP_CALLOUT_V4, 0xb54df241, 0x9dbe, 0x490e, 0xa5, 0x4f, 0xe3, 0x40, 0x1e, 0x52, 0xa6, 0x11);
DEFINE_GUID(FP_WFP_CALLOUT_V6, 0xaeb79aa5, 0xd3da, 0x4394, 0xb6, 0xc7, 0xbb, 0x5b, 0xaa, 0x1f, 0xc7, 0x41);

/* How long to wait for others who are changing the filters, in milliseconds. */
#define FP_WFP_PATIENCE 5000

/* The index of everything that exists once for each version of IP. */
enum { FpIpv4 = 0, FpIpv6, FpIpVersions };

static const GUID *const FpCalloutKeys[FpIpVersions] = {&FP_WFP_CALLOUT_V4, &FP_WFP_CALLOUT_V6};

/* A packet that is being sent. */
typedef struct _FP_LOOP_FRAME {
    PMDL  Mdl;
    UCHAR Data[ANYSIZE_ARRAY];
} FP_LOOP_FRAME, *PFP_LOOP_FRAME;

FP_MODULE g_FpLoopback;

/*
 * The lock comes after FP_OPEN.RequestLock and before all others. It is held
 * during calls to the filter engine, which is a service and may be slow.
 */
static EX_PUSH_LOCK g_Lock;
static ULONG        g_Users;    /* handles bound to g_FpLoopback */
static HANDLE       g_Engine;   /* our session; the filters go away with it */
static BOOLEAN      g_Prepared; /* everything below is set up */

static PNDIS_GENERIC_OBJECT g_NdisObject;
static NDIS_HANDLE          g_Pool;
static HANDLE               g_Injection[FpIpVersions];
static UINT32               g_CalloutIds[FpIpVersions]; /* 0: not registered */
static HANDLE               g_BfeChanges;
static PIO_WORKITEM         g_WorkItem;
static volatile LONG        g_WorkQueued;
static EX_RUNDOWN_REF       g_Rundown; /* callbacks that are running */

static VOID
FpLoopbackLock(VOID)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&g_Lock);
}

static VOID
FpLoopbackUnlock(VOID)
{
    ExReleasePushLockExclusive(&g_Lock);
    KeLeaveCriticalRegion();
}

/* ---- Callouts ---- */

/*
 * Sees every packet that is sent inside the computer, before it is fragmented.
 * It starts with its IP header. This only looks: the packet goes on as if
 * nobody had been here.
 */
static VOID NTAPI
FpLoopbackClassify(_In_ const FWPS_INCOMING_VALUES0 *Values,
                   _In_ const FWPS_INCOMING_METADATA_VALUES0 *Metadata,
                   _Inout_opt_ VOID *LayerData,
                   _In_opt_ const VOID *ClassifyContext,
                   _In_ const FWPS_FILTER2 *Filter,
                   _In_ UINT64 FlowContext,
                   _Inout_ FWPS_CLASSIFY_OUT0 *ClassifyOut)
{
    int version = (Values->layerId == FWPS_LAYER_OUTBOUND_IPPACKET_V6) ? FpIpv6 : FpIpv4;
    PNET_BUFFER_LIST nbl = (PNET_BUFFER_LIST)LayerData;
    FWPS_PACKET_INJECTION_STATE state;
    HANDLE sender = NULL;

    UNREFERENCED_PARAMETER(Metadata);
    UNREFERENCED_PARAMETER(ClassifyContext);
    UNREFERENCED_PARAMETER(Filter);
    UNREFERENCED_PARAMETER(FlowContext);

    if ((ClassifyOut->rights & FWPS_RIGHT_ACTION_WRITE) != 0) {
        ClassifyOut->actionType = FWP_ACTION_CONTINUE;
    }
    if (nbl == NULL || !ExAcquireRundownProtection(&g_Rundown)) {
        return;
    }

    /* The context is the handle that sent the packet. It is only compared. */
    state = FwpsQueryPacketInjectionState0(g_Injection[version], nbl, &sender);
    if (state != FWPS_PACKET_INJECTED_BY_SELF && state != FWPS_PACKET_PREVIOUSLY_INJECTED_BY_SELF) {
        sender = NULL;
    }
    FpCaptureLoopback(nbl, (version == FpIpv6) ? FP_LOOP_IPV6 : FP_LOOP_IPV4, (const FP_OPEN *)sender);
    ExReleaseRundownProtection(&g_Rundown);
}

static NTSTATUS NTAPI
FpLoopbackNotify(_In_ FWPS_CALLOUT_NOTIFY_TYPE Type, _In_ const GUID *FilterKey, _Inout_ FWPS_FILTER2 *Filter)
{
    UNREFERENCED_PARAMETER(Type);
    UNREFERENCED_PARAMETER(FilterKey);
    UNREFERENCED_PARAMETER(Filter);
    return STATUS_SUCCESS;
}

/* ---- Filters ---- */

static VOID
FpLoopbackCloseEngine(VOID)
{
    if (g_Engine != NULL) {
        (VOID)FwpmEngineClose0(g_Engine);
        g_Engine = NULL;
    }
}

/* Sends the traffic inside the computer to our callouts. The caller holds g_Lock. */
static NTSTATUS
FpLoopbackOpenEngine(VOID)
{
    FWPM_SESSION0 session;
    FWPM_SUBLAYER0 sublayer;
    FWPM_CALLOUT0 callout;
    FWPM_FILTER0 filter;
    FWPM_FILTER_CONDITION0 condition;
    NTSTATUS status;
    int version;

    if (FwpmBfeStateGet0() != FWPM_SERVICE_RUNNING) {
        return STATUS_DEVICE_NOT_READY;
    }

    /* Everything that is added in a dynamic session is removed with it. */
    RtlZeroMemory(&session, sizeof(session));
    session.displayData.name = L"FOSSPcap loopback capture";
    session.flags = FWPM_SESSION_FLAG_DYNAMIC;
    session.txnWaitTimeoutInMSec = FP_WFP_PATIENCE;
    status = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &session, &g_Engine);
    if (!NT_SUCCESS(status)) {
        g_Engine = NULL;
        return status;
    }

    RtlZeroMemory(&sublayer, sizeof(sublayer));
    sublayer.subLayerKey = FP_WFP_SUBLAYER;
    sublayer.displayData.name = L"FOSSPcap loopback capture";
    sublayer.weight = 0xffff;
    status = FwpmSubLayerAdd0(g_Engine, &sublayer, NULL);

    for (version = 0; NT_SUCCESS(status) && version < FpIpVersions; version++) {
        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey = *FpCalloutKeys[version];
        callout.displayData.name = L"FOSSPcap loopback capture";
        callout.applicableLayer = (version == FpIpv6) ? FWPM_LAYER_OUTBOUND_IPPACKET_V6 : FWPM_LAYER_OUTBOUND_IPPACKET_V4;
        status = FwpmCalloutAdd0(g_Engine, &callout, NULL, NULL);
        if (!NT_SUCCESS(status)) {
            break;
        }

        RtlZeroMemory(&condition, sizeof(condition));
        condition.fieldKey = FWPM_CONDITION_FLAGS;
        condition.matchType = FWP_MATCH_FLAGS_ALL_SET;
        condition.conditionValue.type = FWP_UINT32;
        condition.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

        RtlZeroMemory(&filter, sizeof(filter));
        filter.displayData.name = L"FOSSPcap loopback capture";
        filter.layerKey = callout.applicableLayer;
        filter.subLayerKey = FP_WFP_SUBLAYER;
        filter.weight.type = FWP_EMPTY;
        filter.numFilterConditions = 1;
        filter.filterCondition = &condition;
        filter.action.type = FWP_ACTION_CALLOUT_INSPECTION;
        filter.action.calloutKey = callout.calloutKey;
        status = FwpmFilterAdd0(g_Engine, &filter, NULL, NULL);
    }
    if (!NT_SUCCESS(status)) {
        FpLoopbackCloseEngine();
    }
    return status;
}

/*
 * The filter engine is the service BFE. When that is restarted our filters are
 * gone, and have to be added again.
 */
static VOID
FpLoopbackRenew(_In_ PDEVICE_OBJECT DeviceObject, _In_opt_ PVOID Context)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    UNREFERENCED_PARAMETER(Context);

    /* First, so that a change from now on is not missed. */
    InterlockedExchange(&g_WorkQueued, 0);

    FpLoopbackLock();
    FpLoopbackCloseEngine();
    if (g_Users != 0) {
        (VOID)FpLoopbackOpenEngine();
    }
    FpLoopbackUnlock();
    ExReleaseRundownProtection(&g_Rundown);
}

/* Called by the filter engine, which waits; the work is therefore done elsewhere. */
static VOID NTAPI
FpLoopbackBfeChanged(_Inout_ VOID *Context, _In_ FWPM_SERVICE_STATE NewState)
{
    UNREFERENCED_PARAMETER(Context);

    if (NewState != FWPM_SERVICE_RUNNING || !ExAcquireRundownProtection(&g_Rundown)) {
        return;
    }
    if (InterlockedExchange(&g_WorkQueued, 1) == 0) {
        IoQueueWorkItem(g_WorkItem, FpLoopbackRenew, DelayedWorkQueue, NULL);
    } else {
        ExReleaseRundownProtection(&g_Rundown);
    }
}

/* ---- Setting up ---- */

/*
 * Undoes FpLoopbackPrepare(), also when that failed halfway. Once the change
 * notification has been subscribed to, g_Lock must not be held, because this
 * waits for FpLoopbackRenew().
 */
static VOID
FpLoopbackUnprepare(VOID)
{
    int version;

    if (g_BfeChanges != NULL) {
        (VOID)FwpmBfeStateUnsubscribeChanges0(g_BfeChanges);
        g_BfeChanges = NULL;
    }
    for (version = 0; version < FpIpVersions; version++) {
        if (g_CalloutIds[version] != 0) {
            (VOID)FwpsCalloutUnregisterById0(g_CalloutIds[version]);
            g_CalloutIds[version] = 0;
        }
    }
    ExWaitForRundownProtectionRelease(&g_Rundown);
    FpLoopbackCloseEngine();

    /* This waits for packets that are being sent. */
    for (version = 0; version < FpIpVersions; version++) {
        if (g_Injection[version] != NULL) {
            (VOID)FwpsInjectionHandleDestroy0(g_Injection[version]);
            g_Injection[version] = NULL;
        }
    }
    if (g_WorkItem != NULL) {
        IoFreeWorkItem(g_WorkItem);
        g_WorkItem = NULL;
    }
    if (g_Pool != NULL) {
        NdisFreeNetBufferListPool(g_Pool);
        g_Pool = NULL;
    }
    if (g_NdisObject != NULL) {
        NdisFreeGenericObject(g_NdisObject);
        g_NdisObject = NULL;
    }
    g_Prepared = FALSE;
}

/* What does not need the filter engine and stays until the driver is unloaded. */
static NTSTATUS
FpLoopbackPrepare(VOID)
{
    NET_BUFFER_LIST_POOL_PARAMETERS params;
    FWPS_CALLOUT2 callout;
    NTSTATUS status = STATUS_INSUFFICIENT_RESOURCES;
    int version;

    if (g_FpDevice == NULL) {
        return STATUS_DEVICE_NOT_READY;
    }
    ExInitializeRundownProtection(&g_Rundown);

    g_NdisObject = NdisAllocateGenericObject(NULL, FP_POOL_TAG, 0);
    if (g_NdisObject == NULL) {
        goto fail;
    }
    NdisZeroMemory(&params, sizeof(params));
    params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    params.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    params.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    params.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    params.fAllocateNetBuffer = TRUE;
    params.PoolTag = FP_POOL_TAG;
    g_Pool = NdisAllocateNetBufferListPool(g_NdisObject, &params);
    g_WorkItem = IoAllocateWorkItem(g_FpDevice);
    if (g_Pool == NULL || g_WorkItem == NULL) {
        goto fail;
    }

    for (version = 0; version < FpIpVersions; version++) {
        status = FwpsInjectionHandleCreate0((ADDRESS_FAMILY)((version == FpIpv6) ? AF_INET6 : AF_INET),
                                            FWPS_INJECTION_TYPE_NETWORK,
                                            &g_Injection[version]);
        if (!NT_SUCCESS(status)) {
            g_Injection[version] = NULL;
            goto fail;
        }
    }

    for (version = 0; version < FpIpVersions; version++) {
        RtlZeroMemory(&callout, sizeof(callout));
        callout.calloutKey = *FpCalloutKeys[version];
        /* Without these, Windows would turn off offloads for the traffic. */
        callout.flags = FWP_CALLOUT_FLAG_ALLOW_OFFLOAD | FWP_CALLOUT_FLAG_ALLOW_RSC;
        callout.classifyFn = FpLoopbackClassify;
        callout.notifyFn = FpLoopbackNotify;
        status = FwpsCalloutRegister2(g_FpDevice, &callout, &g_CalloutIds[version]);
        if (!NT_SUCCESS(status)) {
            g_CalloutIds[version] = 0;
            goto fail;
        }
    }

    /* Last, see FpLoopbackUnprepare(). */
    status = FwpmBfeStateSubscribeChanges0(g_FpDevice, FpLoopbackBfeChanged, NULL, &g_BfeChanges);
    if (!NT_SUCCESS(status)) {
        g_BfeChanges = NULL;
        goto fail;
    }
    g_Prepared = TRUE;
    return STATUS_SUCCESS;

fail:
    FpLoopbackUnprepare();
    return status;
}

_Use_decl_annotations_
NTSTATUS
FpLoopbackAddUser(VOID)
{
    NTSTATUS status = STATUS_SUCCESS;

    FpLoopbackLock();
    if (!g_Prepared) {
        status = FpLoopbackPrepare();
    }
    if (NT_SUCCESS(status) && g_Engine == NULL) {
        status = FpLoopbackOpenEngine();
    }
    if (NT_SUCCESS(status)) {
        g_Users++;
    }
    FpLoopbackUnlock();
    return status;
}

_Use_decl_annotations_
VOID
FpLoopbackRemoveUser(VOID)
{
    FpLoopbackLock();
    NT_ASSERT(g_Users != 0);
    if (--g_Users == 0) {
        FpLoopbackCloseEngine();
    }
    FpLoopbackUnlock();
}

_Use_decl_annotations_
VOID
FpLoopbackInit(VOID)
{
    static const GUID guid = FP_LOOP_ADAPTER_GUID;
    KIRQL irql;

    ExInitializePushLock(&g_Lock);

    g_FpLoopback.State = FpModuleRunning;
    g_FpLoopback.MediaType = (NDIS_MEDIUM)FP_MEDIUM_NULL;
    /* The interface that Windows shows for 127.0.0.1 and ::1. */
    g_FpLoopback.BaseMiniportNetLuid.Info.IfType = IF_TYPE_SOFTWARE_LOOPBACK;
    g_FpLoopback.Guid = guid;
    g_FpLoopback.HasGuid = TRUE;
    InitializeListHead(&g_FpLoopback.Opens);
    FpGuardInit(&g_FpLoopback.SendGuard, FP_SEND_MAX_PENDING);
    FpGuardOpen(&g_FpLoopback.SendGuard);

    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    InsertTailList(&g_FpModules, &g_FpLoopback.Link);
    KeReleaseSpinLock(&g_FpModulesLock, irql);
}

_Use_decl_annotations_
VOID
FpLoopbackDelete(VOID)
{
    /* No handle is open, so nobody can start anything new. */
    NT_ASSERT(g_Users == 0);
    FpModuleRemove(&g_FpLoopback);
    FpGuardClose(&g_FpLoopback.SendGuard);
    if (g_Prepared) {
        FpLoopbackUnprepare();
    }
}

/* ---- Sending ---- */

/* Whether a packet to this address stays in the computer. */
static NTSTATUS
FpLoopbackCheckAddress(_In_ const fp_loop_dest *Dest)
{
    PMIB_UNICASTIPADDRESS_TABLE table = NULL;
    const SOCKADDR_INET *own;
    NTSTATUS status;
    ULONG i;

    if (Dest->loopback) {
        return STATUS_SUCCESS;
    }
    status = GetUnicastIpAddressTable((ADDRESS_FAMILY)((Dest->family == FP_LOOP_IPV6) ? AF_INET6 : AF_INET), &table);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = STATUS_NETWORK_UNREACHABLE;
    for (i = 0; i < table->NumEntries && status != STATUS_SUCCESS; i++) {
        own = &table->Table[i].Address;
        if ((Dest->family == FP_LOOP_IPV6) ? RtlEqualMemory(&own->Ipv6.sin6_addr, Dest->address, 16)
                                           : RtlEqualMemory(&own->Ipv4.sin_addr, Dest->address, 4)) {
            status = STATUS_SUCCESS;
        }
    }
    FreeMibTable(table);
    return status;
}

static VOID NTAPI
FpLoopbackSent(_In_ VOID *Context, _Inout_ NET_BUFFER_LIST *NetBufferList, _In_ BOOLEAN DispatchLevel)
{
    PFP_LOOP_FRAME frame = (PFP_LOOP_FRAME)Context;

    UNREFERENCED_PARAMETER(DispatchLevel);

    FwpsFreeNetBufferList0(NetBufferList);
    NdisFreeMdl(frame->Mdl);
    FpFree(frame);
    FpGuardLeave(&g_FpLoopback.SendGuard, 1);
}

_Use_decl_annotations_
NTSTATUS
FpLoopbackSend(PFP_OPEN Open, const UCHAR *Data, ULONG Length)
{
    PNET_BUFFER_LIST nbl = NULL;
    PFP_LOOP_FRAME frame;
    fp_loop_dest dest;
    NTSTATUS status;

    frame = (PFP_LOOP_FRAME)FpAllocate(FIELD_OFFSET(FP_LOOP_FRAME, Data) + (SIZE_T)Length);
    if (frame == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    /* The caller can still change its buffer, so this is the only look at it. */
    RtlCopyMemory(frame->Data, Data, Length);
    if (!fp_loop_check(frame->Data, Length, &dest)) {
        status = STATUS_INVALID_PARAMETER;
        goto fail;
    }
    status = FpLoopbackCheckAddress(&dest);
    if (!NT_SUCCESS(status)) {
        goto fail;
    }

    Length -= FP_LOOP_HDRLEN;
    frame->Mdl = NdisAllocateMdl(g_NdisObject, frame->Data + FP_LOOP_HDRLEN, Length);
    if (frame->Mdl == NULL) {
        status = STATUS_INSUFFICIENT_RESOURCES;
        goto fail;
    }
    status = FwpsAllocateNetBufferAndNetBufferList0(g_Pool, 0, 0, frame->Mdl, 0, Length, &nbl);
    if (!NT_SUCCESS(status)) {
        nbl = NULL;
        goto fail;
    }

    /* It comes by FpLoopbackClassify(), which is where it is captured. */
    status = FwpsInjectNetworkSendAsync0(g_Injection[(dest.family == FP_LOOP_IPV6) ? FpIpv6 : FpIpv4],
                                         Open,
                                         0,
                                         UNSPECIFIED_COMPARTMENT_ID,
                                         nbl,
                                         FpLoopbackSent,
                                         frame);
    if (NT_SUCCESS(status)) {
        return STATUS_SUCCESS;
    }

fail:
    if (nbl != NULL) {
        FwpsFreeNetBufferList0(nbl);
    }
    if (frame != NULL) {
        if (frame->Mdl != NULL) {
            NdisFreeMdl(frame->Mdl);
        }
        FpFree(frame);
    }
    FpGuardLeave(&g_FpLoopback.SendGuard, 1);
    return status;
}
