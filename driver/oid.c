/*
 * OID requests, and promiscuous mode, which depends on one of them.
 *
 * Requests from the drivers above are passed on as they are, in a clone, as
 * NDIS requires. The exception is OID_GEN_CURRENT_PACKET_FILTER, to which
 * promiscuous mode is added while a capture wants it; see core/hwfilter.h.
 *
 * Only one change of the packet filter is in progress at a time. FilterBusy
 * says so, and whoever sets it owns HwFilter until it is cleared again. A
 * request from above that arrives meanwhile is kept in FilterQueued. There is at
 * most one, because NDIS waits for one request before it sends the next.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"

C_ASSERT(FP_HWF_PROMISCUOUS == NDIS_PACKET_TYPE_PROMISCUOUS);
C_ASSERT(FP_HWF_ALL_LOCAL == NDIS_PACKET_TYPE_ALL_LOCAL);

/*
 * What a request that we passed down belongs to: the request from above that it
 * is a clone of, or else our own FP_OID.
 */
typedef struct _FP_OID_SOURCE {
    PNDIS_OID_REQUEST Original;
    PFP_OID           Own;
} FP_OID_SOURCE, *PFP_OID_SOURCE;

C_ASSERT(sizeof(FP_OID_SOURCE) <= RTL_FIELD_SIZE(NDIS_OID_REQUEST, SourceReserved));

static PFP_OID_SOURCE
FpOidSource(_In_ PNDIS_OID_REQUEST Request)
{
    return (PFP_OID_SOURCE)(PVOID)&Request->SourceReserved[0];
}

static NDIS_STATUS FpFilterForward(_Inout_ PFP_MODULE Module, _Inout_ PNDIS_OID_REQUEST Request);

/* ---- Turns in changing the packet filter ---- */

static VOID
FpFilterPublish(_Inout_ PFP_MODULE Module)
{
    InterlockedExchange(&Module->Sift, Module->CanSift && Module->HwFilter.sift);
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FpFilterAcquire(_Inout_ PFP_MODULE Module)
{
    BOOLEAN acquired;
    KIRQL irql;

    for (;;) {
        KeAcquireSpinLock(&Module->OidLock, &irql);
        acquired = !Module->FilterBusy;
        if (acquired) {
            Module->FilterBusy = TRUE;
            KeClearEvent(&Module->FilterFree);
        }
        KeReleaseSpinLock(&Module->OidLock, irql);
        if (acquired) {
            return;
        }
        (VOID)KeWaitForSingleObject(&Module->FilterFree, Executive, KernelMode, FALSE, NULL);
    }
}

/* Ends a turn, and starts that of a request that has been waiting for it. */
_IRQL_requires_max_(DISPATCH_LEVEL)
static VOID
FpFilterRelease(_Inout_ PFP_MODULE Module)
{
    PNDIS_OID_REQUEST queued;
    NDIS_STATUS status;
    KIRQL irql;

    KeAcquireSpinLock(&Module->OidLock, &irql);
    queued = Module->FilterQueued;
    Module->FilterQueued = NULL;
    if (queued == NULL) {
        Module->FilterBusy = FALSE;
        KeSetEvent(&Module->FilterFree, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseSpinLock(&Module->OidLock, irql);

    if (queued != NULL) {
        status = FpFilterForward(Module, queued);
        if (status != NDIS_STATUS_PENDING) {
            NdisFOidRequestComplete(Module->FilterHandle, queued, status);
        }
    }
}

/* ---- Requests from above ---- */

/* Copies the results of a clone to the original, and frees the clone. */
static VOID
FpOidFinish(_Inout_ PFP_MODULE Module, _In_ PNDIS_OID_REQUEST Clone, _In_ NDIS_STATUS Status)
{
    PNDIS_OID_REQUEST original = FpOidSource(Clone)->Original;
    BOOLEAN filter;
    KIRQL irql;

    KeAcquireSpinLock(&Module->OidLock, &irql);
    Module->OidPending = NULL;
    filter = Module->OidPendingIsFilter;
    Module->OidPendingIsFilter = FALSE;
    KeReleaseSpinLock(&Module->OidLock, irql);

    switch (Clone->RequestType) {
    case NdisRequestSetInformation:
        original->DATA.SET_INFORMATION.BytesRead = Clone->DATA.SET_INFORMATION.BytesRead;
        original->DATA.SET_INFORMATION.BytesNeeded = Clone->DATA.SET_INFORMATION.BytesNeeded;
        break;
    case NdisRequestMethod:
        original->DATA.METHOD_INFORMATION.OutputBufferLength = Clone->DATA.METHOD_INFORMATION.OutputBufferLength;
        original->DATA.METHOD_INFORMATION.BytesWritten = Clone->DATA.METHOD_INFORMATION.BytesWritten;
        original->DATA.METHOD_INFORMATION.BytesRead = Clone->DATA.METHOD_INFORMATION.BytesRead;
        original->DATA.METHOD_INFORMATION.BytesNeeded = Clone->DATA.METHOD_INFORMATION.BytesNeeded;
        break;
    default:
        original->DATA.QUERY_INFORMATION.BytesWritten = Clone->DATA.QUERY_INFORMATION.BytesWritten;
        original->DATA.QUERY_INFORMATION.BytesNeeded = Clone->DATA.QUERY_INFORMATION.BytesNeeded;
        break;
    }
    original->SupportedRevision = Clone->SupportedRevision;
    NdisFreeCloneOidRequest(Module->FilterHandle, Clone);

    if (filter) {
        fp_hwf_commit(&Module->HwFilter, Status == NDIS_STATUS_SUCCESS);
        FpFilterPublish(Module);
        FpFilterRelease(Module);
    }
}

static PNDIS_OID_REQUEST
FpOidClone(_In_ PFP_MODULE Module, _In_ PNDIS_OID_REQUEST Request)
{
    PNDIS_OID_REQUEST clone;

    if (NdisAllocateCloneOidRequest(Module->FilterHandle, Request, FP_POOL_TAG, &clone) != NDIS_STATUS_SUCCESS) {
        return NULL;
    }
    FpOidSource(clone)->Original = Request;
    FpOidSource(clone)->Own = NULL;
    return clone;
}

static NDIS_STATUS
FpOidSubmit(_Inout_ PFP_MODULE Module, _In_ PNDIS_OID_REQUEST Clone, _In_ BOOLEAN Filter)
{
    NDIS_STATUS status;
    KIRQL irql;

    KeAcquireSpinLock(&Module->OidLock, &irql);
    Module->OidPending = Clone;
    Module->OidPendingIsFilter = Filter;
    KeReleaseSpinLock(&Module->OidLock, irql);

    status = NdisFOidRequest(Module->FilterHandle, Clone);
    if (status != NDIS_STATUS_PENDING) {
        FpOidFinish(Module, Clone, status);
    }
    return status;
}

/* Sets the packet filter for the drivers above. Uses up the caller's turn. */
static NDIS_STATUS
FpFilterForward(PFP_MODULE Module, PNDIS_OID_REQUEST Request)
{
    PNDIS_OID_REQUEST clone;
    ULONG above;

    clone = FpOidClone(Module, Request);
    if (clone == NULL) {
        FpFilterRelease(Module);
        return NDIS_STATUS_RESOURCES;
    }

    RtlCopyMemory(&above, Request->DATA.SET_INFORMATION.InformationBuffer, sizeof(above));
    Module->FilterValue = fp_hwf_prepare(&Module->HwFilter, above);
    FpFilterPublish(Module);
    clone->DATA.SET_INFORMATION.InformationBuffer = &Module->FilterValue;
    clone->DATA.SET_INFORMATION.InformationBufferLength = sizeof(Module->FilterValue);
    return FpOidSubmit(Module, clone, TRUE);
}

_Use_decl_annotations_
NDIS_STATUS
FpOidRequest(NDIS_HANDLE FilterModuleContext, PNDIS_OID_REQUEST OidRequest)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;
    PNDIS_OID_REQUEST clone;
    BOOLEAN queued;
    KIRQL irql;

    if (OidRequest->RequestType == NdisRequestSetInformation &&
        OidRequest->DATA.SET_INFORMATION.Oid == OID_GEN_CURRENT_PACKET_FILTER &&
        OidRequest->DATA.SET_INFORMATION.InformationBufferLength >= sizeof(ULONG) &&
        OidRequest->PortNumber == NDIS_DEFAULT_PORT_NUMBER) {
        KeAcquireSpinLock(&module->OidLock, &irql);
        queued = module->FilterBusy;
        if (queued) {
            NT_ASSERT(module->FilterQueued == NULL);
            module->FilterQueued = OidRequest;
        } else {
            module->FilterBusy = TRUE;
            KeClearEvent(&module->FilterFree);
        }
        KeReleaseSpinLock(&module->OidLock, irql);
        return queued ? NDIS_STATUS_PENDING : FpFilterForward(module, OidRequest);
    }

    clone = FpOidClone(module, OidRequest);
    if (clone == NULL) {
        return NDIS_STATUS_RESOURCES;
    }
    return FpOidSubmit(module, clone, FALSE);
}

_Use_decl_annotations_
VOID
FpOidRequestComplete(NDIS_HANDLE FilterModuleContext, PNDIS_OID_REQUEST OidRequest, NDIS_STATUS Status)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;
    PNDIS_OID_REQUEST original = FpOidSource(OidRequest)->Original;
    PFP_OID own = FpOidSource(OidRequest)->Own;

    if (original == NULL) {
        own->Status = Status;
        KeSetEvent(&own->Done, IO_NO_INCREMENT, FALSE);
        return;
    }
    FpOidFinish(module, OidRequest, Status);
    NdisFOidRequestComplete(module->FilterHandle, original, Status);
}

_Use_decl_annotations_
VOID
FpCancelOidRequest(NDIS_HANDLE FilterModuleContext, PVOID RequestId)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;
    PNDIS_OID_REQUEST queued = NULL;
    BOOLEAN pending;
    KIRQL irql;

    KeAcquireSpinLock(&module->OidLock, &irql);
    if (module->FilterQueued != NULL && module->FilterQueued->RequestId == RequestId) {
        queued = module->FilterQueued;
        module->FilterQueued = NULL;
    }
    pending = module->OidPending != NULL && module->OidPending->RequestId == RequestId;
    KeReleaseSpinLock(&module->OidLock, irql);

    if (queued != NULL) {
        NdisFOidRequestComplete(module->FilterHandle, queued, NDIS_STATUS_REQUEST_ABORTED);
    }
    if (pending) {
        NdisFCancelOidRequest(module->FilterHandle, RequestId);
    }
}

/* ---- Requests of our own ---- */

/* Queries or sets a ULONG, and waits for the answer. The caller has the turn. */
_IRQL_requires_(PASSIVE_LEVEL)
static NDIS_STATUS
FpOidRun(_Inout_ PFP_MODULE Module, _In_ NDIS_REQUEST_TYPE Type, _In_ NDIS_OID Oid, _Inout_ PULONG Value)
{
    PFP_OID own = &Module->OwnOid;
    NDIS_STATUS status;

    RtlZeroMemory(own, sizeof(*own));
    KeInitializeEvent(&own->Done, NotificationEvent, FALSE);
    own->Value = *Value;
    own->Request.Header.Type = NDIS_OBJECT_TYPE_OID_REQUEST;
    own->Request.Header.Revision = NDIS_OID_REQUEST_REVISION_1;
    own->Request.Header.Size = NDIS_SIZEOF_OID_REQUEST_REVISION_1;
    own->Request.RequestType = Type;
    own->Request.RequestId = own;
    own->Request.RequestHandle = Module->FilterHandle;
    if (Type == NdisRequestSetInformation) {
        own->Request.DATA.SET_INFORMATION.Oid = Oid;
        own->Request.DATA.SET_INFORMATION.InformationBuffer = &own->Value;
        own->Request.DATA.SET_INFORMATION.InformationBufferLength = sizeof(own->Value);
    } else {
        own->Request.DATA.QUERY_INFORMATION.Oid = Oid;
        own->Request.DATA.QUERY_INFORMATION.InformationBuffer = &own->Value;
        own->Request.DATA.QUERY_INFORMATION.InformationBufferLength = sizeof(own->Value);
    }
    FpOidSource(&own->Request)->Own = own;

    status = NdisFOidRequest(Module->FilterHandle, &own->Request);
    if (status == NDIS_STATUS_PENDING) {
        (VOID)KeWaitForSingleObject(&own->Done, Executive, KernelMode, FALSE, NULL);
        status = own->Status;
    }
    if (status == NDIS_STATUS_SUCCESS && Type != NdisRequestSetInformation) {
        if (own->Request.DATA.QUERY_INFORMATION.BytesWritten < sizeof(own->Value)) {
            status = NDIS_STATUS_FAILURE;
        } else {
            *Value = own->Value;
        }
    }
    return status;
}

/* Tells the adapter if promiscuous mode is to change. The caller has the turn. */
_IRQL_requires_(PASSIVE_LEVEL)
static NDIS_STATUS
FpFilterUpdate(_Inout_ PFP_MODULE Module, _In_ BOOLEAN Always)
{
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    ULONG value;

    value = fp_hwf_prepare(&Module->HwFilter, Module->HwFilter.above);
    FpFilterPublish(Module);
    if (Always || value != Module->HwFilter.card) {
        status = FpOidRun(Module, NdisRequestSetInformation, OID_GEN_CURRENT_PACKET_FILTER, &value);
    }
    fp_hwf_commit(&Module->HwFilter, status == NDIS_STATUS_SUCCESS);
    FpFilterPublish(Module);
    return status;
}

/* One user more. */
_IRQL_requires_(PASSIVE_LEVEL)
static NTSTATUS
FpFilterAddUser(_Inout_ PFP_MODULE Module)
{
    NDIS_STATUS status = NDIS_STATUS_SUCCESS;
    ULONG current = 0;

    FpFilterAcquire(Module);
    if (!Module->HwFilter.known) {
        /* It was set before this module was attached. */
        status = FpOidRun(Module, NdisRequestQueryInformation, OID_GEN_CURRENT_PACKET_FILTER, &current);
        if (status == NDIS_STATUS_SUCCESS) {
            fp_hwf_learn(&Module->HwFilter, current);
        }
    }
    if (status == NDIS_STATUS_SUCCESS) {
        Module->HwFilter.users++;
        /* An adapter that has been reset may have forgotten what it was told. */
        status = FpFilterUpdate(Module, TRUE);
        if (status != NDIS_STATUS_SUCCESS) {
            Module->HwFilter.users--;
        }
    }
    FpFilterRelease(Module);

    /* libpcap carries on without promiscuous mode after this error only. */
    return (status == NDIS_STATUS_SUCCESS) ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

_IRQL_requires_(PASSIVE_LEVEL)
static VOID
FpFilterRemoveUser(_Inout_ PFP_MODULE Module)
{
    FpFilterAcquire(Module);
    Module->HwFilter.users--;
    /* If this fails, FpOidSetActive() tries again. */
    (VOID)FpFilterUpdate(Module, FALSE);
    FpFilterRelease(Module);
}

/* ---- Interface ---- */

_Use_decl_annotations_
VOID
FpOidInit(PFP_MODULE Module, const NDIS_FILTER_ATTACH_PARAMETERS *AttachParameters)
{
    const NDIS_RECEIVE_FILTER_CAPABILITIES *filters;

    KeInitializeSpinLock(&Module->OidLock);
    KeInitializeEvent(&Module->FilterFree, NotificationEvent, TRUE);
    FpGuardInit(&Module->OidGuard, MAXULONG / 2);
    fp_hwf_init(&Module->HwFilter);
    if (AttachParameters->MacAddressLength == sizeof(Module->Mac)) {
        RtlCopyMemory(Module->Mac, AttachParameters->CurrentMacAddress, sizeof(Module->Mac));
        /*
         * With VMQ or SR-IOV the adapter also receives for the addresses of
         * virtual machines, and those packets must get through.
         */
        filters = AttachParameters->ReceiveFilterCapabilities;
        Module->CanSift = (BOOLEAN)(filters == NULL ||
                                    (filters->EnabledFilterTypes & NDIS_RECEIVE_FILTER_VMQ_FILTERS_ENABLED) == 0);
    }
}

_Use_decl_annotations_
VOID
FpOidSetActive(PFP_MODULE Module, BOOLEAN Active)
{
    FpFilterAcquire(Module);
    Module->HwFilter.active = Active;
    if (Module->HwFilter.known) {
        (VOID)FpFilterUpdate(Module, FALSE);
    }
    FpFilterRelease(Module);
}

_Use_decl_annotations_
VOID
FpOidStop(PFP_MODULE Module)
{
    FpGuardClose(&Module->OidGuard);
    NT_ASSERT(!Module->FilterBusy && !Module->HwFilter.active);
}

_Use_decl_annotations_
NTSTATUS
FpOpenSetPromiscuous(PFP_OPEN Open, BOOLEAN Enable)
{
    NTSTATUS status = STATUS_SUCCESS;
    PFP_MODULE module;
    KIRQL irql;

    if (Open->Promiscuous == Enable) {
        return STATUS_SUCCESS;
    }

    /* The module stays in place while this lock is held, and then while the guard is. */
    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    module = Open->Module;
    if (module == &g_FpLoopback) {
        /* Everything there is to see is for this computer. */
        KeReleaseSpinLock(&g_FpModulesLock, irql);
        return STATUS_SUCCESS;
    }
    if (module != NULL && FpGuardEnter(&module->OidGuard) != FP_GATE_ENTERED) {
        module = NULL;
    }
    KeReleaseSpinLock(&g_FpModulesLock, irql);
    if (module == NULL) {
        return Open->Bound ? STATUS_DEVICE_REMOVED : STATUS_INVALID_DEVICE_STATE;
    }

    if (Enable && module->MediaType != NdisMedium802_3) {
        status = STATUS_NOT_SUPPORTED;
    } else if (Enable) {
        status = FpFilterAddUser(module);
    }
    if (NT_SUCCESS(status)) {
        KeAcquireSpinLock(&Open->Lock, &irql);
        Open->Promiscuous = Enable;
        KeReleaseSpinLock(&Open->Lock, irql);
        if (!Enable) {
            FpFilterRemoveUser(module);
        }
    }
    FpGuardLeave(&module->OidGuard, 1);
    return status;
}
