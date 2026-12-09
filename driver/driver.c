/*
 * FOSSPcap NDIS lightweight filter driver.
 *
 * Milestone 0: an empty filter. It registers with NDIS and implements only the
 * four mandatory lifecycle handlers (attach, detach, restart, pause). Because
 * no send, receive or OID handlers are registered, NDIS bypasses this filter
 * for all traffic. The purpose is to prove that the driver builds, installs,
 * binds, survives pause/restart and unloads before any data-path code exists.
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

static NDIS_HANDLE g_FpFilterDriver;
static LIST_ENTRY  g_FpModules;
static KSPIN_LOCK  g_FpModulesLock;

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

    DriverObject->DriverUnload = FpUnload;

    status = NdisFRegisterFilterDriver(DriverObject,
                                       (NDIS_HANDLE)DriverObject,
                                       &chars,
                                       &g_FpFilterDriver);
    if (status != NDIS_STATUS_SUCCESS) {
        g_FpFilterDriver = NULL;
    }
    return status;
}

_Use_decl_annotations_
VOID
FpUnload(PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    /* NDIS detaches every module before the driver is unloaded. */
    if (g_FpFilterDriver != NULL) {
        NdisFDeregisterFilterDriver(g_FpFilterDriver);
        g_FpFilterDriver = NULL;
    }
    NT_ASSERT(IsListEmpty(&g_FpModules));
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

    module = (PFP_MODULE)NdisAllocateMemoryWithTagPriority(NdisFilterHandle,
                                                           sizeof(*module),
                                                           FP_POOL_TAG,
                                                           NormalPoolPriority);
    if (module == NULL) {
        return NDIS_STATUS_RESOURCES;
    }
    NdisZeroMemory(module, sizeof(*module));
    module->FilterHandle = NdisFilterHandle;
    module->State = FpModulePaused;
    module->MediaType = AttachParameters->MiniportMediaType;
    module->BaseMiniportIfIndex = AttachParameters->BaseMiniportIfIndex;
    module->BaseMiniportNetLuid = AttachParameters->BaseMiniportNetLuid;

    NdisZeroMemory(&attrs, sizeof(attrs));
    attrs.Header.Type = NDIS_OBJECT_TYPE_FILTER_ATTRIBUTES;
    attrs.Header.Revision = NDIS_FILTER_ATTRIBUTES_REVISION_1;
    attrs.Header.Size = NDIS_SIZEOF_FILTER_ATTRIBUTES_REVISION_1;
    attrs.Flags = 0;

    status = NdisFSetAttributes(NdisFilterHandle, module, &attrs);
    if (status != NDIS_STATUS_SUCCESS) {
        NdisFreeMemory(module, 0, 0);
        return status;
    }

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
    KIRQL irql;

    NT_ASSERT(module->State == FpModulePaused);

    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    RemoveEntryList(&module->Link);
    KeReleaseSpinLock(&g_FpModulesLock, irql);

    NdisFreeMemory(module, 0, 0);
}

_Use_decl_annotations_
NDIS_STATUS
FpRestart(NDIS_HANDLE FilterModuleContext,
          PNDIS_FILTER_RESTART_PARAMETERS RestartParameters)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;

    UNREFERENCED_PARAMETER(RestartParameters);

    module->State = FpModuleRunning;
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
     * Nothing is ever outstanding in this milestone, so the pause completes
     * synchronously. Once the filter originates sends, this must wait for them.
     */
    module->State = FpModulePaused;
    return NDIS_STATUS_SUCCESS;
}
