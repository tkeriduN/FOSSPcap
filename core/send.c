/*
 * Frame checks and the send gate. See send.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "send.h"

fp_send_result
fp_send_check(uint32_t len, uint32_t mtu)
{
    if (len < FP_ETH_HDRLEN)
        return FP_SEND_SHORT;
    if (len > FP_SEND_MAX_FRAME || len - FP_ETH_HDRLEN > mtu)
        return FP_SEND_LONG;
    return FP_SEND_OK;
}

void
fp_gate_init(fp_gate *g, uint32_t max)
{
    g->count = 0;
    g->max = max;
    g->open = 0;
}

void
fp_gate_open(fp_gate *g)
{
    g->open = 1;
}

int
fp_gate_close(fp_gate *g)
{
    g->open = 0;
    return g->count == 0;
}

fp_gate_result
fp_gate_enter(fp_gate *g)
{
    if (!g->open)
        return FP_GATE_CLOSED;
    if (g->count >= g->max)
        return FP_GATE_FULL;
    g->count++;
    return FP_GATE_ENTERED;
}

void
fp_gate_hold(fp_gate *g)
{
    g->count++;
}

int
fp_gate_leave(fp_gate *g, uint32_t n)
{
    g->count -= n;
    return !g->open && g->count == 0;
}
