/*
 * The data path: packets are copied to every interested handle and passed on
 * unchanged, all inside the NDIS callback.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"

/* Position in the MDL chain of one NET_BUFFER. */
typedef struct _FP_CURSOR {
    PMDL  FirstMdl;
    ULONG FirstSkip; /* bytes of FirstMdl in front of the packet */
    PMDL  Mdl;       /* current MDL */
    ULONG Skip;      /* bytes of Mdl in front of the packet */
    ULONG Base;      /* packet offset of the first packet byte in Mdl */
} FP_CURSOR, *PFP_CURSOR;

static VOID
FpCursorInit(_Out_ PFP_CURSOR Cursor, _In_ PNET_BUFFER NetBuffer)
{
    Cursor->FirstMdl = NET_BUFFER_CURRENT_MDL(NetBuffer);
    Cursor->FirstSkip = NET_BUFFER_CURRENT_MDL_OFFSET(NetBuffer);
    Cursor->Mdl = Cursor->FirstMdl;
    Cursor->Skip = Cursor->FirstSkip;
    Cursor->Base = 0;
}

/* The bytes of the packet in the current MDL, mapped; NULL if that fails. */
static const UCHAR *
FpCursorMap(_In_ const FP_CURSOR *Cursor, _Out_ PULONG Available)
{
    ULONG size = MmGetMdlByteCount(Cursor->Mdl);
    const UCHAR *va;

    *Available = (size > Cursor->Skip) ? size - Cursor->Skip : 0;
    if (*Available == 0) {
        return NULL;
    }
    va = (const UCHAR *)MmGetSystemAddressForMdlSafe(Cursor->Mdl,
                                                     NormalPagePriority | MdlMappingNoExecute);
    return (va != NULL) ? va + Cursor->Skip : NULL;
}

/* fp_read_fn over an MDL chain. Fast for increasing offsets. */
static int
FpCursorRead(void *ctx, uint32_t off, uint32_t len, uint8_t *dst)
{
    PFP_CURSOR cursor = (PFP_CURSOR)ctx;
    const UCHAR *data;
    ULONG available, skip, n;

    if (off < cursor->Base) {
        cursor->Mdl = cursor->FirstMdl;
        cursor->Skip = cursor->FirstSkip;
        cursor->Base = 0;
    }

    while (len != 0) {
        if (cursor->Mdl == NULL) {
            return -1;
        }
        data = FpCursorMap(cursor, &available);
        skip = off - cursor->Base;
        if (skip >= available) {
            cursor->Base += available;
            cursor->Mdl = NDIS_MDL_LINKAGE(cursor->Mdl);
            cursor->Skip = 0;
            continue;
        }
        if (data == NULL) {
            return -1;
        }
        n = available - skip;
        if (n > len) {
            n = len;
        }
        RtlCopyMemory(dst, data + skip, n);
        dst += n;
        off += n;
        len -= n;
    }
    return 0;
}

static VOID
FpCaptureNetBuffer(_In_ PFP_MODULE Module,
                   _In_ PNET_BUFFER NetBuffer,
                   _In_ LONG Seconds,
                   _In_ LONG Microseconds,
                   _In_opt_ const FP_OPEN *Sender)
{
    ULONG length = NET_BUFFER_DATA_LENGTH(NetBuffer);
    ULONG available = 0;
    FP_CURSOR cursor;
    fp_bpf_pkt pkt;
    PLIST_ENTRY entry;
    PFP_OPEN open;

    FpCursorInit(&cursor, NetBuffer);

    RtlZeroMemory(&pkt, sizeof(pkt));
    pkt.caplen = length;
    pkt.wirelen = length;
    pkt.load = FpCursorRead;
    pkt.ctx = &cursor;
    if (cursor.Mdl != NULL && length != 0) {
        /* Headers are nearly always in the first MDL. */
        pkt.head = FpCursorMap(&cursor, &available);
        if (pkt.head != NULL) {
            pkt.head_len = min(available, length);
        }
    }

    for (entry = Module->Opens.Flink; entry != &Module->Opens; entry = entry->Flink) {
        open = CONTAINING_RECORD(entry, FP_OPEN, Link);

        KeAcquireSpinLockAtDpcLevel(&open->Lock);
        if (open == Sender && open->SkipOwn) {
            KeReleaseSpinLockFromDpcLevel(&open->Lock);
            continue;
        }
        fp_capture_packet(&open->Capture, &pkt, Seconds, Microseconds);
        if (open->Event != NULL && fp_capture_ready(&open->Capture) &&
            KeReadStateEvent(open->Event) == 0) {
            KeSetEvent(open->Event, IO_NETWORK_INCREMENT, FALSE);
        }
        KeReleaseSpinLockFromDpcLevel(&open->Lock);
    }
}

/* Sender is the handle that sends the packets, if they are our own. */
_Use_decl_annotations_
VOID
FpCapture(PFP_MODULE Module, PNET_BUFFER_LIST NetBufferLists, BOOLEAN Receive, const FP_OPEN *Sender)
{
    /* 1601-01-01 to 1970-01-01 in units of 100 ns. */
    static const LONGLONG epoch = 116444736000000000LL;
    PNET_BUFFER_LIST nbl;
    PNET_BUFFER nb;
    LARGE_INTEGER now;
    LONG seconds, microseconds;
    KIRQL irql;

    /* The usual case: nobody is capturing on this adapter. */
    if (ReadNoFence(&Module->OpenCount) == 0) {
        return;
    }

    KeQuerySystemTimePrecise(&now);
    now.QuadPart -= epoch;
    seconds = (LONG)(now.QuadPart / 10000000);
    microseconds = (LONG)((now.QuadPart % 10000000) / 10);

    irql = ExAcquireSpinLockShared(&Module->OpensLock);
    for (nbl = NetBufferLists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl)) {
        /* NDIS loops some sends back; those were captured on the way down. */
        if (Receive && NdisTestNblFlag(nbl, NDIS_NBL_FLAGS_IS_LOOPBACK_PACKET)) {
            continue;
        }
        for (nb = NET_BUFFER_LIST_FIRST_NB(nbl); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
            FpCaptureNetBuffer(Module, nb, seconds, microseconds, Sender);
        }
    }
    ExReleaseSpinLockShared(&Module->OpensLock, irql);
}

_Use_decl_annotations_
VOID
FpSendNetBufferLists(NDIS_HANDLE FilterModuleContext,
                     PNET_BUFFER_LIST NetBufferLists,
                     NDIS_PORT_NUMBER PortNumber,
                     ULONG SendFlags)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;
    PNET_BUFFER_LIST nbl;

    if (ReadAcquire(&module->State) != FpModuleRunning) {
        /* Nothing may be passed down while paused. */
        for (nbl = NetBufferLists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl)) {
            NET_BUFFER_LIST_STATUS(nbl) = NDIS_STATUS_PAUSED;
        }
        NdisFSendNetBufferListsComplete(module->FilterHandle,
                                        NetBufferLists,
                                        NDIS_TEST_SEND_AT_DISPATCH_LEVEL(SendFlags)
                                            ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL
                                            : 0);
        return;
    }

    FpCapture(module, NetBufferLists, FALSE, NULL);
    NdisFSendNetBufferLists(module->FilterHandle, NetBufferLists, PortNumber, SendFlags);
}

_Use_decl_annotations_
VOID
FpReceiveNetBufferLists(NDIS_HANDLE FilterModuleContext,
                        PNET_BUFFER_LIST NetBufferLists,
                        NDIS_PORT_NUMBER PortNumber,
                        ULONG NumberOfNetBufferLists,
                        ULONG ReceiveFlags)
{
    PFP_MODULE module = (PFP_MODULE)FilterModuleContext;

    /*
     * Passing on what comes from below is allowed in every state, and because
     * nothing is kept there is no need for a return handler.
     */
    FpCapture(module, NetBufferLists, TRUE, NULL);
    NdisFIndicateReceiveNetBufferLists(module->FilterHandle,
                                       NetBufferLists,
                                       PortNumber,
                                       NumberOfNetBufferLists,
                                       ReceiveFlags);
}
