/*
 * Ring buffer of capture records. See ring.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "ring.h"

/* (pos + n) modulo the ring size, for pos < size and n <= size. */
static uint32_t
fp_ring_advance(const fp_ring *r, uint32_t pos, uint32_t n)
{
    uint32_t to_end = r->size - pos;

    return (n < to_end) ? pos + n : n - to_end;
}

static void
fp_ring_write(fp_ring *r, uint32_t pos, const uint8_t *src, uint32_t n)
{
    uint32_t first = r->size - pos;

    if (first > n)
        first = n;
    memcpy(r->buf + pos, src, first);
    if (n > first)
        memcpy(r->buf, src + first, n - first);
}

static void
fp_ring_read(const fp_ring *r, uint32_t pos, uint8_t *dst, uint32_t n)
{
    uint32_t first = r->size - pos;

    if (first > n)
        first = n;
    memcpy(dst, r->buf + pos, first);
    if (n > first)
        memcpy(dst + first, r->buf, n - first);
}

void
fp_ring_init(fp_ring *r, uint8_t *mem, uint32_t size)
{
    if (mem == NULL || size > FP_RING_MAX_SIZE)
        size = 0;
    r->buf = (size != 0) ? mem : NULL;
    r->size = size;
    fp_ring_reset(r);
}

void
fp_ring_reset(fp_ring *r)
{
    r->rd = 0;
    r->wr = 0;
    r->used = 0;
}

uint32_t
fp_ring_used(const fp_ring *r)
{
    return r->used;
}

/*
 * Reads and checks the header of the oldest record. Returns the record size,
 * or 0 if the ring is empty or its contents are inconsistent.
 */
static uint32_t
fp_ring_peek(const fp_ring *r, fp_rec_hdr *hdr)
{
    uint32_t total;

    if (r->used < FP_REC_HDRLEN)
        return 0;
    fp_ring_read(r, r->rd, (uint8_t *)hdr, FP_REC_HDRLEN);
    total = fp_rec_size(hdr->caplen);
    if (hdr->hdrlen != FP_REC_HDRLEN || total == 0 || total > r->used)
        return 0;
    return total;
}

uint32_t
fp_ring_next_size(const fp_ring *r)
{
    fp_rec_hdr hdr;

    return fp_ring_peek(r, &hdr);
}

int
fp_ring_put(fp_ring *r, const fp_rec_hdr *hdr, fp_read_fn src, void *ctx)
{
    fp_rec_hdr h;
    uint32_t total, pos, done, n, padding;
    static const uint8_t zeros[FP_REC_ALIGN] = {0};

    if (hdr->hdrlen != FP_REC_HDRLEN)
        return FP_RING_EINVAL;
    total = fp_rec_size(hdr->caplen);
    if (total == 0)
        return FP_RING_EINVAL;
    if (hdr->caplen != 0 && src == NULL)
        return FP_RING_EINVAL;
    if (total > r->size - r->used)
        return FP_RING_FULL;

    /* Nothing below changes rd, wr or used until the record is complete. */

    h = *hdr;
    h.pad = 0; /* never let the caller's padding bytes reach user mode */
    pos = r->wr;
    fp_ring_write(r, pos, (const uint8_t *)&h, FP_REC_HDRLEN);
    pos = fp_ring_advance(r, pos, FP_REC_HDRLEN);

    for (done = 0; done < h.caplen; done += n) {
        n = r->size - pos;
        if (n > h.caplen - done)
            n = h.caplen - done;
        if (src(ctx, done, n, r->buf + pos) != 0)
            return FP_RING_ESRC;
        pos = fp_ring_advance(r, pos, n);
    }

    padding = total - FP_REC_HDRLEN - h.caplen;
    fp_ring_write(r, pos, zeros, padding);

    r->wr = fp_ring_advance(r, r->wr, total);
    r->used += total;
    return FP_RING_OK;
}

static void
fp_ring_drop(fp_ring *r, uint32_t total)
{
    r->rd = fp_ring_advance(r, r->rd, total);
    r->used -= total;
}

uint32_t
fp_ring_get(fp_ring *r, uint8_t *dst, uint32_t dstlen, uint32_t budget)
{
    fp_rec_hdr hdr;
    uint32_t out = 0, total;

    while (r->used != 0 && out < budget) {
        total = fp_ring_peek(r, &hdr);
        if (total == 0) {
            /* Cannot happen unless memory was corrupted; start afresh. */
            fp_ring_reset(r);
            break;
        }
        if (total > dstlen - out)
            break;
        fp_ring_read(r, r->rd, dst + out, total);
        out += total;
        fp_ring_drop(r, total);
    }
    return out;
}

uint32_t
fp_ring_get_short(fp_ring *r, uint8_t *dst, uint32_t dstlen)
{
    fp_rec_hdr hdr;
    uint32_t total, room;

    if (dstlen < FP_REC_HDRLEN)
        return 0;
    total = fp_ring_peek(r, &hdr);
    if (total == 0)
        return 0;

    /* Keep the record size a multiple of the alignment, without padding. */
    room = (dstlen - FP_REC_HDRLEN) & ~(FP_REC_ALIGN - 1);
    if (total > FP_REC_HDRLEN + room) {
        hdr.caplen = room;
        memcpy(dst, &hdr, FP_REC_HDRLEN);
        fp_ring_read(r, fp_ring_advance(r, r->rd, FP_REC_HDRLEN), dst + FP_REC_HDRLEN, room);
        fp_ring_drop(r, total);
        return FP_REC_HDRLEN + room;
    }
    fp_ring_read(r, r->rd, dst, total);
    fp_ring_drop(r, total);
    return total;
}
