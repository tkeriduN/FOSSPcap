/*
 * State of one capture. See capture.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "capture.h"

static void
fp_capture_restart(fp_capture *c)
{
    fp_ring_reset(&c->ring);
    c->overflow = 0;
    c->received = 0;
    c->dropped = 0;
    c->captured = 0;
}

void
fp_capture_init(fp_capture *c)
{
    memset(c, 0, sizeof(*c));
    fp_ring_init(&c->ring, NULL, 0);
}

fp_bpf_insn *
fp_capture_set_filter(fp_capture *c, fp_bpf_insn *prog, uint32_t len)
{
    fp_bpf_insn *old = c->prog;

    c->prog = prog;
    c->prog_len = (prog != NULL) ? len : 0;
    fp_capture_restart(c);
    return old;
}

uint8_t *
fp_capture_set_buffer(fp_capture *c, uint8_t *mem, uint32_t size)
{
    uint8_t *old = c->ring.buf;

    fp_ring_init(&c->ring, mem, size);
    fp_capture_restart(c);
    return old;
}

void
fp_capture_set_min_to_copy(fp_capture *c, uint32_t bytes)
{
    c->min_to_copy = bytes;
}

/* fp_read_fn that serves a whole packet from its head and its 'load' function. */
static int
fp_capture_src(void *ctx, uint32_t off, uint32_t len, uint8_t *dst)
{
    const fp_bpf_pkt *pkt = (const fp_bpf_pkt *)ctx;
    uint32_t n;

    if (off < pkt->head_len) {
        n = pkt->head_len - off;
        if (n > len)
            n = len;
        memcpy(dst, pkt->head + off, n);
        off += n;
        dst += n;
        len -= n;
    }
    if (len == 0)
        return 0;
    if (pkt->load == NULL)
        return -1;
    return pkt->load(pkt->ctx, off, len, dst);
}

void
fp_capture_packet(fp_capture *c, const fp_bpf_pkt *pkt, int32_t tv_sec, int32_t tv_usec)
{
    fp_rec_hdr hdr;
    fp_bpf_pkt src;
    uint32_t caplen;

    c->received++;

    caplen = fp_bpf_run(c->prog, c->prog_len, pkt);
    if (caplen == 0)
        return;
    if (caplen > pkt->caplen)
        caplen = pkt->caplen;

    src = *pkt;
    fp_rec_hdr_init(&hdr, tv_sec, tv_usec, caplen, pkt->wirelen);
    switch (fp_ring_put(&c->ring, &hdr, fp_capture_src, &src)) {
    case FP_RING_OK:
        c->captured++;
        break;
    case FP_RING_FULL:
        c->overflow = 1;
        c->dropped++;
        break;
    default:
        c->dropped++;
        break;
    }
}

int
fp_capture_ready(const fp_capture *c)
{
    uint32_t used = fp_ring_used(&c->ring);
    uint32_t need = c->min_to_copy;

    if (used == 0)
        return 0;
    if (need > c->ring.size / 2)
        need = c->ring.size / 2;
    return used >= need || c->overflow;
}

uint32_t
fp_capture_read(fp_capture *c, uint8_t *dst, uint32_t len, uint32_t done, uint32_t budget)
{
    uint32_t n;

    if (done >= len)
        return 0;
    n = fp_ring_get(&c->ring, dst + done, len - done, budget);
    if (n == 0 && done == 0)
        n = fp_ring_get_short(&c->ring, dst, len);
    if (n != 0)
        c->overflow = 0;
    return n;
}
