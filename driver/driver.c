/*
 * FOSSPcap NDIS lightweight filter driver: driver entry and the life cycle of
 * filter modules.
 *
 * The filter observes traffic and never holds on to it: packets are copied
 * inside the send and receive handlers (recv.c) and passed on unchanged, except
 * that promiscuous mode adds packets that go no further than here. All that a
 * module can have outstanding is frames that it sends itself (inject.c),
 * and it waits for those when it is paused.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"

DRIVER_INITIALIZE DriverEntry;
DRIVER_UNLOAD     FpUnload;
FILTER_ATTACH     FpAttach;
FILTER_DETACH     FpDetach;
FILTER_RESTART    FpRestart;
FILTER_PAUSE      FpPause;
FILTER_STATUS     FpStatus;

NDIS_HANDLE g_FpFilterDriver;
LIST_ENTRY  g_FpModules;
KSPIN_LOCK  g_FpModulesLock;

_Use_decl_annotations_
PVOID
FpAllocate(SIZE_T Size)
{
    PVOID memory = ExAllocatePoolUninitialized(NonPagedPoolNx, Size, FP_POOL_TAG);

    if (memory != NULL) {
        RtlZeroMemory(memory, Size);
    }
    return memory;
}

_Use_decl_annotations_
VOID
FpFree(PVOID Memory)
{
    if (Memory != NULL) {
        ExFreePoolWithTag(Memory, FP_POOL_TAG);
    }
}

_Use_decl_annotations_
NTSTATUS
DriverEntry(PDRIVER_OBJECT DriverObject, PUNICODE_STRING RegistryPath)
{
    NDIS_FILTER_DRIVER_CHARACTERISTICS chars;
    NDIS_STRING friendlyName = RTL_CONSTANT_STRING(FP_FILTER_FRIENDLY_NAME);
    NDIS_STRING uniqueName = RTL_CONSTANT_STRING(FP_FILTER_UNIQUE_NAME);
    NDIS_STRING serviceName = RTL_CONSTANT_STRING(FP_FILTER_SERVICE_NAME);
    NDIS_STATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);

    /* Make pool allocations non-executable on every supported OS (HVCI). */
    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    InitializeListHead(&g_FpModules);
    KeInitializeSpinLock(&g_FpModulesLock);
    FpLoopbackInit();

    NdisZeroMemory(&chars, sizeof(chars));
    chars.Header.Type = NDIS_OBJECT_TYPE_FILTER_DRIVER_CHARACTERISTICS;
    chars.Header.Revision = NDIS_FILTER_CHARACTERISTICS_REVISION_2;
    chars.Header.Size = NDIS_SIZEOF_FILTER_DRIVER_CHARACTERISTICS_REVISION_2;
    chars.MajorNdisVersion = 6;
    chars.MinorNdisVersion = 30;
    chars.MajorDriverVersion = 0;
    chars.MinorDriverVersion = 1;
    chars.Flags = 0;
    chars.FriendlyName = friendlyName;
    chars.UniqueName = uniqueName;
    chars.ServiceName = serviceName;
    chars.AttachHandler = FpAttach;
    chars.DetachHandler = FpDetach;
    chars.RestartHandler = FpRestart;
    chars.PauseHandler = FpPause;
    chars.SendNetBufferListsHandler = FpSendNetBufferLists;
    chars.SendNetBufferListsCompleteHandler = FpSendNetBufferListsComplete;
    chars.ReceiveNetBufferListsHandler = FpReceiveNetBufferLists;
    chars.OidRequestHandler = FpOidRequest;
    chars.OidRequestCompleteHandler = FpOidRequestComplete;
    chars.CancelOidRequestHandler = FpCancelOidRequest;
    /* Required of every filter that has a receive handler. */
    chars.StatusHandler = FpStatus;

    DriverObject->DriverUnload = FpUnload;

    status = NdisFRegisterFilterDriver(DriverObject,
                                       (NDIS_HANDLE)DriverObject,
                                       &chars,
                                       &g_FpFilterDriver);
    if (status != NDIS_STATUS_SUCCESS) {
        g_FpFilterDriver = NULL;
        return status;
    }

    status = FpDeviceCreate();
    if (!NT_SUCCESS(status)) {
        NdisFDeregisterFilterDriver(g_FpFilterDriver);
        g_FpFilterDriver = NULL;
    }
    return status;
}

_Use_decl_annotations_
VOID
FpUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    /* The I/O manager does not unload a driver while handles are open. */
    FpLoopbackDelete();
    FpDeviceDelete();

    /* This detaches every module that is still attached. */
    if (g_FpFilterDriver != NULL) {
        NdisFDeregisterFilterDriver(g_FpFilterDriver);
        g_FpFilterDriver = NULL;
    }
    NT_ASSERT(IsListEmpty(&g_FpModules));
}

/*
 * The base miniport is named "\DEVICE\{GUID}". The GUID is what user mode knows
 * the adapter by.
 */
static BOOLEAN
FpParseMiniportName(_In_ PNDIS_STRING Name, _Out_ GUID *Guid)
{
    UNICODE_STRING tail;
    USHORT chars, i;

    RtlZeroMemory(Guid, sizeof(*Guid));
    if (Name == NULL || Name->Buffer == NULL) {
        return FALSE;
    }
    chars = Name->Length / sizeof(WCHAR);
    for (i = chars; i > 0 && Name->Buffer[i - 1] != L'\\'; i--) {
    }
    tail.Buffer = Name->Buffer + i;
    tail.Length = (USHORT)((chars - i) * sizeof(WCHAR));
    tail.MaximumLength = tail.Length;
    return NT_SUCCESS(RtlGUIDFromString(&tail, Guid));
}

_Use_decl_annotations_
NDIS_STATUS
FpAttach(NDIS_HANDLE NdisFilterHandle,
         NDIS_HANDLE FilterDriverContext,
         PNDIS_FILTER_ATTACH_PARAMETERS AttachParameters)
{
    NDIS_FILTER_ATTRIBUTES attrs;
    PFP_MODULE module;
    NDIS_STATUS status;
    KIRQL irql;

    UNREFERENCED_PARAMETER(FilterDriverContext);

    module = (PFP_MODULE)FpAllocate(sizeof(*module));
    if (module == NULL) {
        return NDIS_STATUS_RESOURCES;
    }
    module->FilterHandle = NdisFilterHandle;
    module->State = FpModulePaused;
    module->MediaType = AttachParameters->MiniportMediaType;
    module->BaseMiniportIfIndex = AttachParameters->BaseMiniportIfIndex;
    module->BaseMiniportNetLuid = AttachParameters->BaseMiniportNetLuid;
    module->HasGuid = FpParseMiniportName(AttachParameters->BaseMiniportName, &module->Guid);
    module->OpensLock = 0;
    InitializeListHead(&module->Opens);
    FpOidInit(module, AttachParameters);
    status = FpSendInit(module);
    if (status != NDIS_STATUS_SUCCESS) {
        FpFree(module);
        return status;
    }

    NdisZeroMemory(&attrs, sizeof(attrs));
    attrs.Header.Type = NDIS_OBJECT_TYPE_FILTER_ATTRIBUTES;
    attrs.Header.Revision = NDIS_FILTER_ATTRIBUTES_REVISION_1;
    attrs.Header.Size = NDIS_SIZEOF_FILTER_ATTRIBUTES_REVISION_1;
    attrs.Flags = 0;

    status = NdisFSetAttributes(NdisFilterHandle, module, &attrs);
    if (status != NDIS_STATUS_SUCCESS) {
        FpSendCleanup(module);
        FpFree(module);
        return status;
    }

    FpGuardOpen(&module->OidGuard);
    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    InsertTailList(&g_FpModules, &module->Link);
    KeReleaseSpinLock(&g_FpModulesLock, irql);

    return NDIS_STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
FpDetach(NDIS_HANDLE FilterModuleContext)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;

    NT_ASSERT(module->State == FpModulePaused);

    /* Handles survive the module; their readers are told that it is gone. */
    FpModuleRemove(module);
    FpOidStop(module);
    FpSendCleanup(module);
    FpFree(module);
}

_Use_decl_annotations_
NDIS_STATUS
FpRestart(NDIS_HANDLE FilterModuleContext,
          PNDIS_FILTER_RESTART_PARAMETERS RestartParameters)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;

    InterlockedExchange(&module->State, FpModuleRunning);
    FpOidSetActive(module, TRUE);
    FpSendStart(module, RestartParameters->RestartAttributes);
    return NDIS_STATUS_SUCCESS;
}

_Use_decl_annotations_
NDIS_STATUS
FpPause(NDIS_HANDLE FilterModuleContext,
        PNDIS_FILTER_PAUSE_PARAMETERS PauseParameters)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;

    UNREFERENCED_PARAMETER(PauseParameters);

    /*
     * NDIS pauses the drivers above this one first, so no send can be on its
     * way through FpSendNetBufferLists(). The adapter below still runs, and
     * completes the frames that this driver has sent itself.
     */
    InterlockedExchange(&module->State, FpModulePaused);
    FpGuardClose(&module->SendGuard);
    FpOidSetActive(module, FALSE);
    return NDIS_STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
FpStatus(NDIS_HANDLE FilterModuleContext, PNDIS_STATUS_INDICATION StatusIndication)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;

    NdisFIndicateStatus(module->FilterHandle, StatusIndication);
}
