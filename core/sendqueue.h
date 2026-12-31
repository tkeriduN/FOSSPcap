/*
 * Walks a send queue, the buffer given to PacketSendPackets().
 *
 * A queue is a sequence of records: a header of 16 bytes (seconds,
 * microseconds, captured length, original length, 32 bits each) and the
 * captured bytes, without any padding. pcap_sendqueue_queue() builds it.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_SENDQUEUE_H
#define FOSSPCAP_CORE_SENDQUEUE_H

#include "fp_port.h"

#define FP_SENDQ_HDRLEN 16u

typedef struct fp_sendq_rec {
    const uint8_t *data; /* points into the queue, not aligned */
    uint32_t       len;
    int32_t        tv_sec;
    int32_t        tv_usec;
} fp_sendq_rec;

/*
 * Decodes the record at 'off'. Returns the offset of the next record, which is
 * 'size' after the last one, or 0 if there is no complete record at 'off'.
 */
uint32_t fp_sendq_next(const uint8_t *queue, uint32_t size, uint32_t off, fp_sendq_rec *rec);

/* Microseconds from 'first' to 'rec', or 0 if the time stamps go backwards. */
uint64_t fp_sendq_delay(const fp_sendq_rec *first, const fp_sendq_rec *rec);

#endif /* FOSSPCAP_CORE_SENDQUEUE_H */
