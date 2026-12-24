/*
 * The data path: packets are copied to every interested handle and passed on
 * unchanged, all inside the NDIS callback. Packets that only arrive because of
 * promiscuous mode are not passed on.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"
#include "loopback.h"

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

/* Whether a packet is for another computer, and nobody above wants those. */
static BOOLEAN
FpIsExcess(_In_ PFP_MODULE Module, _In_ PNET_BUFFER NetBuffer)
{
    FP_CURSOR cursor;
    UCHAR destination[6];

    if (NetBuffer == NULL || NET_BUFFER_DATA_LENGTH(NetBuffer) < sizeof(destination)) {
        return FALSE;
    }
    FpCursorInit(&cursor, NetBuffer);
    return (BOOLEAN)(FpCursorRead(&cursor, 0, sizeof(destination), destination) == 0 &&
                     fp_hwf_is_foreign(destination, Module->Mac));
}

/* 'Family' is 0 for a packet with a link-layer header of its own. */
static VOID
FpCaptureNetBuffer(_In_ PFP_MODULE Module,
                   _In_ PNET_BUFFER NetBuffer,
                   _In_ UINT32 Family,
                   _In_ LONG Seconds,
                   _In_ LONG Microseconds,
                   _In_ BOOLEAN Excess,
                   _In_opt_ const FP_OPEN *Sender)
{
    ULONG length = NET_BUFFER_DATA_LENGTH(NetBuffer);
    ULONG available = 0;
    FP_CURSOR cursor;
    fp_loop_src source;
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
    if (Family != 0) {
        fp_loop_wrap(&pkt, Family, &source);
    }

    for (entry = Module->Opens.Flink; entry != &Module->Opens; entry = entry->Flink) {
        open = CONTAINING_RECORD(entry, FP_OPEN, Link);

        KeAcquireSpinLockAtDpcLevel(&open->Lock);
        if ((open == Sender && open->SkipOwn) || (Excess && !open->Promiscuous)) {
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

static VOID
FpCaptureTime(_Out_ PLONG Seconds, _Out_ PLONG Microseconds)
{
    /* 1601-01-01 to 1970-01-01 in units of 100 ns. */
    static const LONGLONG epoch = 116444736000000000LL;
    LARGE_INTEGER now;

    KeQuerySystemTimePrecise(&now);
    now.QuadPart -= epoch;
    *Seconds = (LONG)(now.QuadPart / 10000000);
    *Microseconds = (LONG)((now.QuadPart % 10000000) / 10);
}

/* Sender is the handle that sends the packets, if they are our own. */
_Use_decl_annotations_
VOID
FpCapture(PFP_MODULE Module, PNET_BUFFER_LIST NetBufferLists, BOOLEAN Receive, const FP_OPEN *Sender)
{
    PNET_BUFFER_LIST nbl;
    PNET_BUFFER nb;
    LONG seconds, microseconds;
    BOOLEAN sift = Receive && ReadNoFence(&Module->Sift) != 0;
    KIRQL irql;

    /* The usual case: nobody is capturing on this adapter. */
    if (ReadNoFence(&Module->OpenCount) == 0) {
        return;
    }

    FpCaptureTime(&seconds, &microseconds);
    irql = ExAcquireSpinLockShared(&Module->OpensLock);
    for (nbl = NetBufferLists; nbl != NULL; nbl = NET_BUFFER_LIST_NEXT_NBL(nbl)) {
        /* NDIS loops some sends back; those were captured on the way down. */
        if (Receive && NdisTestNblFlag(nbl, NDIS_NBL_FLAGS_IS_LOOPBACK_PACKET)) {
            continue;
        }
        for (nb = NET_BUFFER_LIST_FIRST_NB(nbl); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
            FpCaptureNetBuffer(Module, nb, 0, seconds, microseconds, sift && FpIsExcess(Module, nb), Sender);
        }
    }
    ExReleaseSpinLockShared(&Module->OpensLock, irql);
}

_Use_decl_annotations_
VOID
FpCaptureLoopback(PNET_BUFFER_LIST NetBufferList, UINT32 Family, const FP_OPEN *Sender)
{
    PNET_BUFFER nb;
    LONG seconds, microseconds;
    KIRQL irql;

    FpCaptureTime(&seconds, &microseconds);
    irql = ExAcquireSpinLockShared(&g_FpLoopback.OpensLock);
    for (nb = NET_BUFFER_LIST_FIRST_NB(NetBufferList); nb != NULL; nb = NET_BUFFER_NEXT_NB(nb)) {
        FpCaptureNetBuffer(&g_FpLoopback, nb, Family, seconds, microseconds, FALSE, Sender);
    }
    ExReleaseSpinLockShared(&g_FpLoopback.OpensLock, irql);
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

/*
 * Passes on what is not excess. With NDIS_RECEIVE_FLAGS_RESOURCES the caller
 * keeps the packets and must find its list as it was, so the list is cut up
 * and put together again. Otherwise the excess is returned to the adapter.
 */
static VOID
FpReceiveSifted(_In_ PFP_MODULE Module,
                _In_ PNET_BUFFER_LIST NetBufferLists,
                _In_ NDIS_PORT_NUMBER PortNumber,
                _In_ ULONG ReceiveFlags)
{
    PNET_BUFFER_LIST nbl, next, last;
    PNET_BUFFER_LIST keep = NULL, excess = NULL;
    PNET_BUFFER_LIST *keepTail = &keep, *excessTail = &excess;
    ULONG count = 0;

    if (NDIS_TEST_RECEIVE_CANNOT_PEND(ReceiveFlags)) {
        for (nbl = NetBufferLists; nbl != NULL; nbl = next) {
            if (FpIsExcess(Module, NET_BUFFER_LIST_FIRST_NB(nbl))) {
                next = NET_BUFFER_LIST_NEXT_NBL(nbl);
                continue;
            }
            last = nbl;
            count = 1;
            for (next = NET_BUFFER_LIST_NEXT_NBL(last);
                 next != NULL && !FpIsExcess(Module, NET_BUFFER_LIST_FIRST_NB(next));
                 next = NET_BUFFER_LIST_NEXT_NBL(last)) {
                last = next;
                count++;
            }
            NET_BUFFER_LIST_NEXT_NBL(last) = NULL;
            NdisFIndicateReceiveNetBufferLists(Module->FilterHandle, nbl, PortNumber, count, ReceiveFlags);
            NET_BUFFER_LIST_NEXT_NBL(last) = next;
        }
        return;
    }

    for (nbl = NetBufferLists; nbl != NULL; nbl = next) {
        next = NET_BUFFER_LIST_NEXT_NBL(nbl);
        NET_BUFFER_LIST_NEXT_NBL(nbl) = NULL;
        if (FpIsExcess(Module, NET_BUFFER_LIST_FIRST_NB(nbl))) {
            *excessTail = nbl;
            excessTail = &NET_BUFFER_LIST_NEXT_NBL(nbl);
        } else {
            *keepTail = nbl;
            keepTail = &NET_BUFFER_LIST_NEXT_NBL(nbl);
            count++;
        }
    }
    if (excess != NULL) {
        NdisFReturnNetBufferLists(Module->FilterHandle,
                                  excess,
                                  NDIS_TEST_RECEIVE_AT_DISPATCH_LEVEL(ReceiveFlags)
                                      ? NDIS_RETURN_FLAGS_DISPATCH_LEVEL
                                      : 0);
    }
    if (keep != NULL) {
        NdisFIndicateReceiveNetBufferLists(Module->FilterHandle, keep, PortNumber, count, ReceiveFlags);
    }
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
    if (ReadNoFence(&module->Sift) != 0) {
        FpReceiveSifted(module, NetBufferLists, PortNumber, ReceiveFlags);
        return;
    }
    NdisFIndicateReceiveNetBufferLists(module->FilterHandle,
                                       NetBufferLists,
                                       PortNumber,
                                       NumberOfNetBufferLists,
                                       ReceiveFlags);
}
