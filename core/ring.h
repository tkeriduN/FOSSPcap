/*
 * Ring buffer of capture records.
 *
 * One ring belongs to one open capture handle. The driver stores a record for
 * every packet that passes the filter; a read copies out as many whole records
 * as fit in the caller's buffer.
 *
 * The ring does no locking and allocates nothing: the caller supplies the
 * memory and serialises all calls on one ring.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_RING_H
#define FOSSPCAP_CORE_RING_H

#include "fp_port.h"
#include "record.h"

/* Largest supported ring, so that offset arithmetic cannot wrap. */
#define FP_RING_MAX_SIZE 0x40000000u

typedef struct fp_ring {
    uint8_t *buf;
    uint32_t size;  /* bytes at buf; 0 means "no buffer", everything is dropped */
    uint32_t rd;    /* offset of the oldest record */
    uint32_t wr;    /* offset where the next record goes */
    uint32_t used;  /* bytes occupied by records */
} fp_ring;

/* Results of fp_ring_put(). */
#define FP_RING_OK     0  /* record stored */
#define FP_RING_FULL   1  /* not enough free space; nothing stored */
#define FP_RING_EINVAL 2  /* malformed header; nothing stored */
#define FP_RING_ESRC   3  /* the data source failed; nothing stored */

/*
 * Attaches 'size' bytes at 'mem' and empties the ring. A size above
 * FP_RING_MAX_SIZE is treated as 0.
 */
void fp_ring_init(fp_ring *r, uint8_t *mem, uint32_t size);

/* Discards all records. */
void fp_ring_reset(fp_ring *r);

/* Bytes currently occupied by records. */
uint32_t fp_ring_used(const fp_ring *r);

/* Size of the oldest record, or 0 if the ring is empty. */
uint32_t fp_ring_next_size(const fp_ring *r);

/*
 * Appends one record: 'hdr' followed by hdr->caplen bytes obtained from 'src'
 * (offsets 0 .. caplen-1) and zero padding. Either the whole record is stored
 * or the ring is left unchanged.
 */
int fp_ring_put(fp_ring *r, const fp_rec_hdr *hdr, fp_read_fn src, void *ctx);

/*
 * Moves whole records, oldest first, into 'dst' until the next one would not
 * fit, at least 'budget' bytes have been moved or the ring is empty. Returns
 * the number of bytes written, which is 0 if the ring is empty or 'dstlen' is
 * smaller than the oldest record.
 */
uint32_t fp_ring_get(fp_ring *r, uint8_t *dst, uint32_t dstlen, uint32_t budget);

/*
 * Moves the oldest record into 'dst', shortened to fit: caplen is reduced and
 * the rest of the record is discarded. Returns the number of bytes written,
 * which is 0 if the ring is empty or 'dstlen' is less than FP_REC_HDRLEN.
 */
uint32_t fp_ring_get_short(fp_ring *r, uint8_t *dst, uint32_t dstlen);

#endif /* FOSSPCAP_CORE_RING_H */
