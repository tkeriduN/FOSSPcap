/*
 * Handles to the control device: binding, configuration and reads. Writes are
 * in inject.c.
 *
 * See fosspcap.h for the locking rules.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"
#include "version.h"

/* How much a read copies before it lets the data path in again. */
#define FP_READ_BUDGET 0x10000u

/*
 * A push lock and not a fast mutex, because it leaves the IRQL at
 * PASSIVE_LEVEL, which ObReferenceObjectByHandle() requires.
 */
static VOID
FpOpenLock(_Inout_ PFP_OPEN Open)
{
    KeEnterCriticalRegion();
    ExAcquirePushLockExclusive(&Open->RequestLock);
}

static VOID
FpOpenUnlock(_Inout_ PFP_OPEN Open)
{
    ExReleasePushLockExclusive(&Open->RequestLock);
    KeLeaveCriticalRegion();
}

C_ASSERT(sizeof(GUID) == sizeof(((fp_bind_req *)0)->guid));

_Use_decl_annotations_
NTSTATUS
FpOpenCreate(PFP_OPEN *Open)
{
    static volatile LONG64 last;
    PFP_OPEN open = (PFP_OPEN)FpAllocate(sizeof(*open));

    *Open = open;
    if (open == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    open->Number = InterlockedIncrement64(&last);
    ExInitializePushLock(&open->RequestLock);
    KeInitializeSpinLock(&open->Lock);
    fp_capture_init(&open->Capture);
    return STATUS_SUCCESS;
}

_Use_decl_annotations_
VOID
FpOpenUnbind(PFP_OPEN Open)
{
    PFP_MODULE module;
    KIRQL irql;

    /*
     * Requests that are still on their way must not undo any of this, so they
     * are refused from now on.
     */
    FpOpenLock(Open);
    Open->Closed = TRUE;
    (VOID)FpOpenSetPromiscuous(Open, FALSE);

    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    module = Open->Module;
    if (module != NULL) {
        ExAcquireSpinLockExclusiveAtDpcLevel(&module->OpensLock);
        RemoveEntryList(&Open->Link);
        InterlockedDecrement(&module->OpenCount);
        ExReleaseSpinLockExclusiveFromDpcLevel(&module->OpensLock);
        Open->Module = NULL;
    }
    KeReleaseSpinLock(&g_FpModulesLock, irql);
    if (module == &g_FpLoopback) {
        FpLoopbackRemoveUser();
    }
    FpOpenUnlock(Open);
}

_Use_decl_annotations_
VOID
FpOpenFree(PFP_OPEN Open)
{
    /* The handle is unlinked and has no requests, so no lock is needed. */
    NT_ASSERT(Open->Module == NULL);
    FpFree(fp_capture_set_filter(&Open->Capture, NULL, 0));
    FpFree(fp_capture_set_buffer(&Open->Capture, NULL, 0));
    if (Open->Event != NULL) {
        ObDereferenceObject(Open->Event);
    }
    FpFree(Open);
}

_Use_decl_annotations_
VOID
FpModuleRemove(PFP_MODULE Module)
{
    PFP_OPEN open;
    KIRQL irql;

    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    RemoveEntryList(&Module->Link);

    ExAcquireSpinLockExclusiveAtDpcLevel(&Module->OpensLock);
    while (!IsListEmpty(&Module->Opens)) {
        open = CONTAINING_RECORD(RemoveHeadList(&Module->Opens), FP_OPEN, Link);
        InterlockedDecrement(&Module->OpenCount);
        open->Module = NULL;

        KeAcquireSpinLockAtDpcLevel(&open->Lock);
        open->Removed = TRUE;
        if (open->Event != NULL) {
            KeSetEvent(open->Event, IO_NO_INCREMENT, FALSE);
        }
        KeReleaseSpinLockFromDpcLevel(&open->Lock);
    }
    ExReleaseSpinLockExclusiveFromDpcLevel(&Module->OpensLock);
    KeReleaseSpinLock(&g_FpModulesLock, irql);
}

_Use_decl_annotations_
NTSTATUS
FpOpenRead(PFP_OPEN Open, PUCHAR Buffer, ULONG Length, PULONG BytesRead)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG done = 0, n;
    KIRQL irql;

    *BytesRead = 0;
    if (Length < FP_REC_HDRLEN) {
        return STATUS_BUFFER_TOO_SMALL;
    }

    /* Keeps the records of concurrent reads from being interleaved. */
    FpOpenLock(Open);
    if (!Open->Bound) {
        FpOpenUnlock(Open);
        return STATUS_INVALID_DEVICE_STATE;
    }

    do {
        KeAcquireSpinLock(&Open->Lock, &irql);
        n = fp_capture_read(&Open->Capture, Buffer, Length, done, FP_READ_BUDGET);
        done += n;
        if (n == 0) {
            if (Open->Removed) {
                /* What was captured before the adapter went away is served first. */
                if (done == 0) {
                    status = STATUS_DEVICE_REMOVED;
                }
            } else if (Open->Event != NULL && !fp_capture_ready(&Open->Capture)) {
                KeClearEvent(Open->Event);
            }
        }
        KeReleaseSpinLock(&Open->Lock, irql);
    } while (n != 0);

    FpOpenUnlock(Open);
    *BytesRead = done;
    return status;
}

static VOID
FpDescribeModule(_In_ const FP_MODULE *Module, _Out_ fp_adapter_info *Info)
{
    RtlCopyMemory(Info->guid, &Module->Guid, sizeof(GUID));
    Info->luid = Module->BaseMiniportNetLuid.Value;
    Info->if_index = Module->BaseMiniportIfIndex;
    Info->medium = (INT32)Module->MediaType;
}

static NTSTATUS
FpOpenBind(_Inout_ PFP_OPEN Open, _In_ const fp_bind_req *Request, _Inout_ fp_adapter_info *Info)
{
    NTSTATUS status = STATUS_NO_SUCH_DEVICE;
    BOOLEAN loopback = (BOOLEAN)RtlEqualMemory(&g_FpLoopback.Guid, Request->guid, sizeof(GUID));
    PLIST_ENTRY entry;
    PFP_MODULE module;
    KIRQL irql;

    if (Open->Bound) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    if (loopback) {
        NTSTATUS ready = FpLoopbackAddUser();

        if (!NT_SUCCESS(ready)) {
            return ready;
        }
    }

    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    for (entry = g_FpModules.Flink; entry != &g_FpModules; entry = entry->Flink) {
        module = CONTAINING_RECORD(entry, FP_MODULE, Link);
        if (!module->HasGuid || !RtlEqualMemory(&module->Guid, Request->guid, sizeof(GUID))) {
            continue;
        }
        ExAcquireSpinLockExclusiveAtDpcLevel(&module->OpensLock);
        InsertTailList(&module->Opens, &Open->Link);
        InterlockedIncrement(&module->OpenCount);
        ExReleaseSpinLockExclusiveFromDpcLevel(&module->OpensLock);
        Open->Module = module;
        Open->Bound = TRUE;
        FpDescribeModule(module, Info);
        status = STATUS_SUCCESS;
        break;
    }
    KeReleaseSpinLock(&g_FpModulesLock, irql);
    if (loopback && !NT_SUCCESS(status)) {
        FpLoopbackRemoveUser();
    }
    return status;
}

static NTSTATUS
FpOpenSetFilter(_Inout_ PFP_OPEN Open, _In_opt_ const VOID *Program, _In_ ULONG Count)
{
    NTSTATUS status = STATUS_SUCCESS;
    fp_bpf_insn *program = NULL;
    fp_bpf_insn *old;
    KIRQL irql;

    if (Count != 0) {
        program = (fp_bpf_insn *)FpAllocate(Count * sizeof(*program));
        if (program == NULL) {
            status = STATUS_INSUFFICIENT_RESOURCES;
        } else {
            RtlCopyMemory(program, Program, Count * sizeof(*program));
            if (!fp_bpf_validate(program, Count)) {
                FpFree(program);
                program = NULL;
                status = STATUS_INVALID_PARAMETER;
            }
        }
    }

    /*
     * On failure the previous filter is removed as well. libpcap then filters
     * in user mode, and an old filter left in place would hide packets that
     * the new one accepts.
     */
    KeAcquireSpinLock(&Open->Lock, &irql);
    old = fp_capture_set_filter(&Open->Capture, program, Count);
    KeReleaseSpinLock(&Open->Lock, irql);
    FpFree(old);
    return status;
}

static NTSTATUS
FpOpenSetBuffer(_Inout_ PFP_OPEN Open, _In_ ULONG Size)
{
    PUCHAR memory = NULL;
    PUCHAR old;
    KIRQL irql;

    if (Size != 0) {
        memory = (PUCHAR)FpAllocate(Size);
        if (memory == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
    }
    KeAcquireSpinLock(&Open->Lock, &irql);
    old = fp_capture_set_buffer(&Open->Capture, memory, Size);
    KeReleaseSpinLock(&Open->Lock, irql);
    FpFree(old);
    return STATUS_SUCCESS;
}

static NTSTATUS
FpOpenSetEvent(_Inout_ PFP_OPEN Open, _In_ UINT64 Handle, _In_ KPROCESSOR_MODE RequestorMode)
{
    PKEVENT event, old;
    NTSTATUS status;
    KIRQL irql;

    if (Handle > (UINT64)MAXULONG_PTR) {
        return STATUS_INVALID_HANDLE;
    }
    status = ObReferenceObjectByHandle((HANDLE)(ULONG_PTR)Handle,
                                       EVENT_MODIFY_STATE,
                                       *ExEventObjectType,
                                       RequestorMode,
                                       (PVOID *)&event,
                                       NULL);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    KeAcquireSpinLock(&Open->Lock, &irql);
    old = Open->Event;
    Open->Event = event;
    if (Open->Removed || fp_capture_ready(&Open->Capture)) {
        KeSetEvent(event, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseSpinLock(&Open->Lock, irql);

    if (old != NULL) {
        ObDereferenceObject(old);
    }
    return STATUS_SUCCESS;
}

static ULONG
FpListAdapters(_Out_writes_bytes_(sizeof(fp_adapter_list) + Max * sizeof(fp_adapter_info)) PVOID Buffer,
               _In_ ULONG Max)
{
    fp_adapter_list *list = (fp_adapter_list *)Buffer;
    fp_adapter_info *info = (fp_adapter_info *)(list + 1);
    ULONG total = 0, count = 0;
    PLIST_ENTRY entry;
    PFP_MODULE module;
    KIRQL irql;

    KeAcquireSpinLock(&g_FpModulesLock, &irql);
    for (entry = g_FpModules.Flink; entry != &g_FpModules; entry = entry->Flink) {
        module = CONTAINING_RECORD(entry, FP_MODULE, Link);
        if (!module->HasGuid) {
            continue;
        }
        total++;
        if (count < Max) {
            FpDescribeModule(module, &info[count]);
            count++;
        }
    }
    KeReleaseSpinLock(&g_FpModulesLock, irql);

    list->total = total;
    list->count = count;
    return sizeof(*list) + count * sizeof(*info);
}

static ULONG
FpGetVersion(_Out_writes_bytes_(sizeof(fp_version_info)) PVOID Buffer)
{
    fp_version_info *version = (fp_version_info *)Buffer;

    version->abi = FP_ABI_VERSION;
    version->major = FOSSPCAP_VERSION_MAJOR;
    version->minor = FOSSPCAP_VERSION_MINOR;
    version->patch = FOSSPCAP_VERSION_PATCH;
    return sizeof(*version);
}

static ULONG
FpOpenGetStats(_Inout_ PFP_OPEN Open, _Out_writes_bytes_(sizeof(fp_stats)) PVOID Buffer)
{
    fp_stats *stats = (fp_stats *)Buffer;
    KIRQL irql;

    KeAcquireSpinLock(&Open->Lock, &irql);
    stats->received = Open->Capture.received;
    stats->dropped = Open->Capture.dropped;
    stats->if_dropped = 0;
    stats->captured = Open->Capture.captured;
    KeReleaseSpinLock(&Open->Lock, irql);
    return sizeof(*stats);
}

_Use_decl_annotations_
NTSTATUS
FpOpenControl(PFP_OPEN Open,
              ULONG Code,
              PVOID Buffer,
              ULONG InputLength,
              ULONG OutputLength,
              KPROCESSOR_MODE RequestorMode,
              PULONG BytesReturned)
{
    NTSTATUS status = STATUS_SUCCESS;
    fp_request request;
    KIRQL irql;

    *BytesReturned = 0;

    /* Buffer is a kernel copy (METHOD_BUFFERED), shared by input and output. */
    switch (fp_request_parse(Code, Buffer, InputLength, OutputLength, &request)) {
    case FP_REQ_OK:
        break;
    case FP_REQ_BAD_LENGTH:
        return STATUS_INFO_LENGTH_MISMATCH;
    case FP_REQ_BAD_VALUE:
        return STATUS_INVALID_PARAMETER;
    case FP_REQ_OUT_SMALL:
        return STATUS_BUFFER_TOO_SMALL;
    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }

    FpOpenLock(Open);
    if (Open->Closed) {
        FpOpenUnlock(Open);
        return STATUS_FILE_CLOSED;
    }
    switch (Code) {
    case FP_IOCTL_GET_VERSION:
        *BytesReturned = FpGetVersion(Buffer);
        break;
    case FP_IOCTL_LIST_ADAPTERS:
        *BytesReturned = FpListAdapters(Buffer, request.list_max);
        break;
    case FP_IOCTL_BIND:
        status = FpOpenBind(Open, &request.bind, (fp_adapter_info *)Buffer);
        if (NT_SUCCESS(status)) {
            *BytesReturned = sizeof(fp_adapter_info);
        }
        break;
    case FP_IOCTL_SET_BPF:
        status = FpOpenSetFilter(Open, Buffer, request.insn_count);
        break;
    case FP_IOCTL_SET_BUFFER:
        status = FpOpenSetBuffer(Open, request.value);
        break;
    case FP_IOCTL_SET_MIN_TO_COPY:
        KeAcquireSpinLock(&Open->Lock, &irql);
        fp_capture_set_min_to_copy(&Open->Capture, request.value);
        if (Open->Event != NULL && fp_capture_ready(&Open->Capture)) {
            KeSetEvent(Open->Event, IO_NO_INCREMENT, FALSE);
        }
        KeReleaseSpinLock(&Open->Lock, irql);
        break;
    case FP_IOCTL_SET_EVENT:
        status = FpOpenSetEvent(Open, request.event, RequestorMode);
        break;
    case FP_IOCTL_SET_LOOPBACK:
        KeAcquireSpinLock(&Open->Lock, &irql);
        Open->SkipOwn = (request.value == FP_LOOPBACK_OFF);
        KeReleaseSpinLock(&Open->Lock, irql);
        break;
    case FP_IOCTL_SET_PROMISCUOUS:
        status = FpOpenSetPromiscuous(Open, (BOOLEAN)(request.value != 0));
        break;
    case FP_IOCTL_GET_STATS:
        *BytesReturned = FpOpenGetStats(Open, Buffer);
        break;
    default:
        status = STATUS_INVALID_DEVICE_REQUEST;
        break;
    }
    FpOpenUnlock(Open);
    return status;
}
