/*
 * Decisions about sending that do not depend on the kernel: which frames are
 * acceptable, and the gate that counts the sends in progress on one adapter.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_SEND_H
#define FOSSPCAP_CORE_SEND_H

#include "fp_port.h"

#define FP_ETH_HDRLEN 14u

/* Assumed until the adapter has told its MTU. */
#define FP_SEND_DEFAULT_MTU 1500u

/* No frame is longer than this, whatever MTU an adapter claims to have. */
#define FP_SEND_MAX_FRAME 0x10000u

/* Frames that may be in progress on one adapter at the same time. */
#define FP_SEND_MAX_PENDING 512u

typedef enum fp_send_result {
    FP_SEND_OK = 0,
    FP_SEND_SHORT, /* no complete Ethernet header */
    FP_SEND_LONG   /* more than the adapter can send */
} fp_send_result;

/* Checks the length of an Ethernet frame, header included and FCS excluded. */
fp_send_result fp_send_check(uint32_t len, uint32_t mtu);

/*
 * Counts operations in progress, so that an adapter can be paused: closing the
 * gate stops new operations, and whoever ends the last one is told to wake the
 * thread that waits for that. All calls on one gate must be serialised.
 */
typedef struct fp_gate {
    uint32_t count;
    uint32_t max;
    int      open;
} fp_gate;

typedef enum fp_gate_result {
    FP_GATE_ENTERED = 0,
    FP_GATE_CLOSED,
    FP_GATE_FULL
} fp_gate_result;

/* A closed gate that lets 'max' operations in once it is opened. */
void fp_gate_init(fp_gate *g, uint32_t max);

void fp_gate_open(fp_gate *g);

/* Returns nonzero if nothing is in progress, so that there is nothing to wait for. */
int fp_gate_close(fp_gate *g);

/* Starts an operation. */
fp_gate_result fp_gate_enter(fp_gate *g);

/*
 * Starts another operation on behalf of one that is in progress. This is
 * allowed after the gate has been closed, and is not subject to the limit.
 */
void fp_gate_hold(fp_gate *g);

/* Ends 'n' operations. Returns nonzero if a closed gate has become idle. */
int fp_gate_leave(fp_gate *g, uint32_t n);

#endif /* FOSSPCAP_CORE_SEND_H */
