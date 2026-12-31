/*
 * Guards: they count the threads and frames that use a module, so that NDIS
 * can be made to wait for them before the module is paused or freed.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap.h"

_Use_decl_annotations_
VOID
FpGuardInit(PFP_GUARD Guard, ULONG Max)
{
    KeInitializeSpinLock(&Guard->Lock);
    KeInitializeEvent(&Guard->Idle, NotificationEvent, FALSE);
    fp_gate_init(&Guard->Gate, Max);
}

_Use_decl_annotations_
VOID
FpGuardOpen(PFP_GUARD Guard)
{
    KIRQL irql;

    KeAcquireSpinLock(&Guard->Lock, &irql);
    fp_gate_open(&Guard->Gate);
    KeReleaseSpinLock(&Guard->Lock, irql);
}

_Use_decl_annotations_
VOID
FpGuardClose(PFP_GUARD Guard)
{
    BOOLEAN idle;
    KIRQL irql;

    KeAcquireSpinLock(&Guard->Lock, &irql);
    KeClearEvent(&Guard->Idle);
    idle = (BOOLEAN)(fp_gate_close(&Guard->Gate) != 0);
    KeReleaseSpinLock(&Guard->Lock, irql);
    if (idle) {
        return;
    }

    (VOID)KeWaitForSingleObject(&Guard->Idle, Executive, KernelMode, FALSE, NULL);

    /*
     * The event was set with the lock held. Once the lock has been acquired
     * here, the thread that set it does not touch the guard any more.
     */
    KeAcquireSpinLock(&Guard->Lock, &irql);
    KeReleaseSpinLock(&Guard->Lock, irql);
}

_Use_decl_annotations_
fp_gate_result
FpGuardEnter(PFP_GUARD Guard)
{
    fp_gate_result result;
    KIRQL irql;

    KeAcquireSpinLock(&Guard->Lock, &irql);
    result = fp_gate_enter(&Guard->Gate);
    KeReleaseSpinLock(&Guard->Lock, irql);
    return result;
}

_Use_decl_annotations_
VOID
FpGuardHold(PFP_GUARD Guard)
{
    KIRQL irql;

    KeAcquireSpinLock(&Guard->Lock, &irql);
    fp_gate_hold(&Guard->Gate);
    KeReleaseSpinLock(&Guard->Lock, irql);
}

_Use_decl_annotations_
VOID
FpGuardLeave(PFP_GUARD Guard, ULONG Count)
{
    KIRQL irql;

    KeAcquireSpinLock(&Guard->Lock, &irql);
    if (fp_gate_leave(&Guard->Gate, Count)) {
        KeSetEvent(&Guard->Idle, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseSpinLock(&Guard->Lock, irql);
}
