/*
 * Sending: frames written to a handle are copied and handed to the adapter
 * below this filter.
 *
 * Every frame in progress, and every thread that is sending one, is counted in
 * the gate of its module. NDIS is only allowed to finish a pause, and hence to
 * detach the module, when that count is zero. This is what keeps the module
 * alive without a reference count of its own.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"

/* One frame in progress; the NET_BUFFER points to it. */
typedef struct _FP_FRAME {
    PMDL  Mdl;
    UCHAR Data[ANYSIZE_ARRAY];
} FP_FRAME, *PFP_FRAME;

#define FP_FRAME_OF(NetBuffer) (*(PFP_FRAME *)&NET_BUFFER_PROTOCOL_RESERVED(NetBuffer)[0])

/* How long a write waits for earlier frames to be sent, in milliseconds. */
#define FP_SEND_PATIENCE 2000

_Use_decl_annotations_
NDIS_STATUS
FpSendInit(PFP_MODULE Module)
{
    NET_BUFFER_LIST_POOL_PARAMETERS params;

    KeInitializeSpinLock(&Module->SendLock);
    KeInitializeEvent(&Module->SendIdle, NotificationEvent, FALSE);
    fp_gate_init(&Module->SendGate, FP_SEND_MAX_PENDING);
    Module->Mtu = FP_SEND_DEFAULT_MTU;

    NdisZeroMemory(&params, sizeof(params));
    params.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    params.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    params.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    params.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    params.fAllocateNetBuffer = TRUE;
    params.PoolTag = FP_POOL_TAG;
    Module->SendPool = NdisAllocateNetBufferListPool(Module->FilterHandle, &params);
    return (Module->SendPool != NULL) ? NDIS_STATUS_SUCCESS : NDIS_STATUS_RESOURCES;
}

_Use_decl_annotations_
VOID
FpSendCleanup(PFP_MODULE Module)
{
    NT_ASSERT(Module->SendGate.count == 0);
    if (Module->SendPool != NULL) {
        NdisFreeNetBufferListPool(Module->SendPool);
        Module->SendPool = NULL;
    }
}

_Use_decl_annotations_
VOID
FpSendStart(PFP_MODULE Module, PNDIS_RESTART_ATTRIBUTES Attributes)
{
    PNDIS_RESTART_GENERAL_ATTRIBUTES general;
    KIRQL irql;

    KeAcquireSpinLock(&Module->SendLock, &irql);
    for (; Attributes != NULL; Attributes = Attributes->Next) {
        if (Attributes->Oid == OID_GEN_MINIPORT_RESTART_ATTRIBUTES &&
            Attributes->DataLength >= NDIS_SIZEOF_RESTART_GENERAL_ATTRIBUTES_REVISION_1) {
            general = (PNDIS_RESTART_GENERAL_ATTRIBUTES)Attributes->Data;
            Module->Mtu = general->MtuSize;
        }
    }
    fp_gate_open(&Module->SendGate);
    KeReleaseSpinLock(&Module->SendLock, irql);
}

_Use_decl_annotations_
VOID
FpSendStop(PFP_MODULE Module)
{
    BOOLEAN idle;
    KIRQL irql;

    KeAcquireSpinLock(&Module->SendLock, &irql);
    KeClearEvent(&Module->SendIdle);
    idle = (BOOLEAN)(fp_gate_close(&Module->SendGate) != 0);
    KeReleaseSpinLock(&Module->SendLock, irql);
    if (idle) {
        return;
    }

    (VOID)KeWaitForSingleObject(&Module->SendIdle, Executive, KernelMode, FALSE, NULL);

    /*
     * The event was set with the lock held. Once the lock has been acquired
     * here, the thread that set it does not touch the module any more.
     */
    KeAcquireSpinLock(&Module->SendLock, &irql);
    KeReleaseSpinLock(&Module->SendLock, irql);
}

/* The module must not be used after this, unless something else holds it. */
static VOID
FpSendLeave(_Inout_ PFP_MODULE Module, _In_ ULONG Count)
{
    KIRQL irql;

    KeAcquireSpinLock(&Module->SendLock, &irql);
    if (fp_gate_leave(&Module->SendGate, Count)) {
        KeSetEvent(&Module->SendIdle, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseSpinLock(&Module->SendLock, irql);
}

/* Enters the gate of the module that the handle is bound to. */
static NTSTATUS
FpSendEnter(_In_ PFP_OPEN Open, _In_ ULONG Length, _Outptr_result_maybenull_ PFP_MODULE *Module)
{
    NTSTATUS status;
    PFP_MODULE module;
    KIRQL irql;

    *Module = NULL;

    /* The module stays in place while this lock is held. */
    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    module = Open->Module;
    if (module == NULL) {
        status = Open->Removed ? STATUS_DEVICE_REMOVED : STATUS_INVALID_DEVICE_STATE;
    } else if (module->MediaType != NdisMedium802_3) {
        status = STATUS_NOT_SUPPORTED;
    } else {
        KeAcquireSpinLockAtDpcLevel(&module->SendLock);
        if (fp_send_check(Length, module->Mtu) != FP_SEND_OK) {
            status = STATUS_INVALID_BUFFER_SIZE;
        } else {
            switch (fp_gate_enter(&module->SendGate)) {
            case FP_GATE_ENTERED:
                *Module = module;
                status = STATUS_SUCCESS;
                break;
            case FP_GATE_FULL:
                status = STATUS_DEVICE_BUSY;
                break;
            default:
                status = STATUS_DEVICE_NOT_READY;
                break;
            }
        }
        KeReleaseSpinLockFromDpcLevel(&module->SendLock);
    }
    KeReleaseSpinLock(&g_FpModulesLock, irql);
    return status;
}

static VOID
FpFrameFree(_In_ PNET_BUFFER_LIST NetBufferList)
{
    PFP_FRAME frame = FP_FRAME_OF(NET_BUFFER_LIST_FIRST_NB(NetBufferList));

    NdisFreeNetBufferList(NetBufferList);
    NdisFreeMdl(frame->Mdl);
    FpFree(frame);
}

static PNET_BUFFER_LIST
FpFrameCreate(_In_ PFP_MODULE Module, _In_reads_bytes_(Length) const UCHAR *Data, _In_ ULONG Length)
{
    PNET_BUFFER_LIST nbl;
    PFP_FRAME frame;

    frame = (PFP_FRAME)FpAllocate(FIELD_OFFSET(FP_FRAME, Data) + (SIZE_T)Length);
    if (frame == NULL) {
        return NULL;
    }
    /* The caller can still change its buffer, so this is the only look at it. */
    RtlCopyMemory(frame->Data, Data, Length);

    frame->Mdl = NdisAllocateMdl(Module->FilterHandle, frame->Data, Length);
    if (frame->Mdl == NULL) {
        FpFree(frame);
        return NULL;
    }
    nbl = NdisAllocateNetBufferAndNetBufferList(Module->SendPool, 0, 0, frame->Mdl, 0, Length);
    if (nbl == NULL) {
        NdisFreeMdl(frame->Mdl);
        FpFree(frame);
        return NULL;
    }
    nbl->SourceHandle = Module->FilterHandle;
    FP_FRAME_OF(NET_BUFFER_LIST_FIRST_NB(nbl)) = frame;
    return nbl;
}

_Use_decl_annotations_
NTSTATUS
FpOpenWrite(PFP_OPEN Open, const UCHAR *Data, ULONG Length)
{
    PNET_BUFFER_LIST nbl;
    PFP_MODULE module;
    LARGE_INTEGER delay;
    ULONGLONG deadline = KeQueryInterruptTime() + FP_SEND_PATIENCE * 10000ull;
    NTSTATUS status;
    KIRQL irql;

    /*
     * A program that writes faster than the adapter sends is slowed down. The
     * module may go away while this waits, so it is looked up each time.
     */
    for (;;) {
        status = FpSendEnter(Open, Length, &module);
        if (status != STATUS_DEVICE_BUSY || KeQueryInterruptTime() >= deadline) {
            break;
        }
        delay.QuadPart = -10000; /* 1 ms */
        (VOID)KeDelayExecutionThread(KernelMode, FALSE, &delay);
    }
    if (module == NULL) {
        return status;
    }

    nbl = FpFrameCreate(module, Data, Length);
    if (nbl == NULL) {
        FpSendLeave(module, 1);
        return STATUS_INSUFFICIENT_RESOURCES;
    }

    /* NDIS does not show a filter its own frames. */
    FpCapture(module, nbl, FALSE, Open);

    /* One count for the frame, and one until this thread is done with NDIS. */
    KeAcquireSpinLock(&module->SendLock, &irql);
    fp_gate_hold(&module->SendGate);
    KeReleaseSpinLock(&module->SendLock, irql);

    NdisFSendNetBufferLists(module->FilterHandle, nbl, NDIS_DEFAULT_PORT_NUMBER, 0);
    FpSendLeave(module, 1);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
FpSendNetBufferListsComplete(NDIS_HANDLE FilterModuleContext,
                             PNET_BUFFER_LIST NetBufferLists,
                             ULONG SendCompleteFlags)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;
    PNET_BUFFER_LIST nbl, next;
    PNET_BUFFER_LIST own = NULL, others = NULL;
    PNET_BUFFER_LIST *othersTail = &others;
    ULONG count = 0;

    for (nbl = NetBufferLists; nbl != NULL; nbl = next) {
        next = NET_BUFFER_LIST_NEXT_NBL(nbl);
        NET_BUFFER_LIST_NEXT_NBL(nbl) = NULL;
        if (nbl->SourceHandle == module->FilterHandle) {
            NET_BUFFER_LIST_NEXT_NBL(nbl) = own;
            own = nbl;
        } else {
            *othersTail = nbl;
            othersTail = &NET_BUFFER_LIST_NEXT_NBL(nbl);
        }
    }

    if (others != NULL) {
        NdisFSendNetBufferListsComplete(module->FilterHandle, others, SendCompleteFlags);
    }

    for (nbl = own; nbl != NULL; nbl = next) {
        next = NET_BUFFER_LIST_NEXT_NBL(nbl);
        NET_BUFFER_LIST_NEXT_NBL(nbl) = NULL;
        FpFrameFree(nbl);
        count++;
    }
    if (count != 0) {
        /* Last, because this may let the module go away. */
        FpSendLeave(module, count);
    }
}
