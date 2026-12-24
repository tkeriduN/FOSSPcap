/*
 * State of one capture: filter, buffer, counters and wake-up policy.
 *
 * One of these belongs to every open handle. The driver supplies the memory
 * and the locking: all calls on one capture must be serialised.
 *
 * The reader waits on an event. The functions here say when that event has to
 * be set, through fp_capture_ready(). The driver sets the event when a packet
 * makes the capture ready and clears it when a read leaves it not ready. The
 * event may also be set by others at any time, to interrupt the reader.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_CAPTURE_H
#define FOSSPCAP_CORE_CAPTURE_H

#include "bpf.h"
#include "ring.h"

typedef struct fp_capture {
    fp_ring      ring;
    fp_bpf_insn *prog;        /* NULL: every packet is captured in full */
    uint32_t     prog_len;
    uint32_t     min_to_copy; /* buffered bytes that wake the reader */
    int          overflow;    /* a packet did not fit since the last read */
    uint32_t     received;    /* packets seen */
    uint32_t     dropped;     /* packets that passed the filter but were lost */
    uint32_t     captured;    /* packets stored */
} fp_capture;

/* No filter, no buffer (so that every packet is dropped), all counters 0. */
void fp_capture_init(fp_capture *c);

/*
 * Installs a program that fp_bpf_validate() has accepted, or removes the
 * filter if 'prog' is NULL. Buffered packets are discarded, because they were
 * selected by the previous filter, and the counters restart. Returns the
 * previous program, for the caller to free.
 */
fp_bpf_insn *fp_capture_set_filter(fp_capture *c, fp_bpf_insn *prog, uint32_t len);

/*
 * Replaces the buffer; buffered packets are discarded and the counters
 * restart. Returns the previous memory, for the caller to free.
 */
uint8_t *fp_capture_set_buffer(fp_capture *c, uint8_t *mem, uint32_t size);

/*
 * Sets how much must be buffered before the reader is woken. 0 means any
 * packet. Values above half the buffer behave as half the buffer, since a
 * reader that is only woken by a nearly full buffer would lose packets.
 */
void fp_capture_set_min_to_copy(fp_capture *c, uint32_t bytes);

/* Filters one packet and stores it if it passes. */
void fp_capture_packet(fp_capture *c, const fp_bpf_pkt *pkt, int32_t tv_sec, int32_t tv_usec);

/* Nonzero if a waiting reader should be woken. */
int fp_capture_ready(const fp_capture *c);

/*
 * Copies whole records into 'dst' + 'done', where 'dst' has 'len' bytes and
 * the first 'done' were filled by earlier calls for the same read. Stops after
 * about 'budget' bytes so that the caller can release its lock in between.
 * Returns the number of bytes copied; 0 means that the read is complete.
 *
 * A record that does not even fit in an empty 'dst' is shortened, with caplen
 * adjusted: left in place it would block every later read. That needs 'len' to
 * be at least FP_REC_HDRLEN.
 */
uint32_t fp_capture_read(fp_capture *c, uint8_t *dst, uint32_t len, uint32_t done, uint32_t budget);

#endif /* FOSSPCAP_CORE_CAPTURE_H */
