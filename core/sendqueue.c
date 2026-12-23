/*
 * Send queues. See sendqueue.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "sendqueue.h"

uint32_t
fp_sendq_next(const uint8_t *queue, uint32_t size, uint32_t off, fp_sendq_rec *rec)
{
    uint32_t caplen;

    memset(rec, 0, sizeof(*rec));
    if (off > size || size - off < FP_SENDQ_HDRLEN)
        return 0;
    memcpy(&caplen, queue + off + 8, sizeof(caplen));
    if (caplen > size - off - FP_SENDQ_HDRLEN)
        return 0;

    memcpy(&rec->tv_sec, queue + off, sizeof(rec->tv_sec));
    memcpy(&rec->tv_usec, queue + off + 4, sizeof(rec->tv_usec));
    rec->data = queue + off + FP_SENDQ_HDRLEN;
    rec->len = caplen;
    return off + FP_SENDQ_HDRLEN + caplen;
}

/* Microseconds since 1901, offset so that it cannot be negative. */
static uint64_t
to_usec(const fp_sendq_rec *rec)
{
    uint64_t sec = (uint64_t)((uint32_t)rec->tv_sec ^ 0x80000000u);
    uint64_t usec = (uint64_t)((uint32_t)rec->tv_usec ^ 0x80000000u);

    return sec * 1000000u + usec;
}

uint64_t
fp_sendq_delay(const fp_sendq_rec *first, const fp_sendq_rec *rec)
{
    uint64_t a = to_usec(first);
    uint64_t b = to_usec(rec);

    return (b > a) ? b - a : 0;
}
