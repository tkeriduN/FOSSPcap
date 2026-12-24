/*
 * Fuzz target for the request parser and the capture state.
 *
 * The input is a list of operations, each a header of four bytes (operation,
 * argument, 16-bit length) and that many bytes of payload. Together they
 * imitate what a hostile client can do with one handle: control requests with
 * arbitrary input, reads of any size, and packets arriving in between. The
 * requests are carried out the way driver/open.c does it.
 *
 * See fuzz_core.c for FP_FUZZ_STANDALONE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <stdio.h>
#include <stdlib.h>

#include "capture.h"
#include "request.h"

#define REQUIRE(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond); \
            abort(); \
        } \
    } while (0)

static const uint32_t codes[] = {
    FP_IOCTL_GET_VERSION, FP_IOCTL_LIST_ADAPTERS, FP_IOCTL_BIND, FP_IOCTL_SET_BPF,
    FP_IOCTL_SET_BUFFER, FP_IOCTL_SET_MIN_TO_COPY, FP_IOCTL_SET_EVENT, FP_IOCTL_GET_STATS,
};

typedef struct tail_src {
    const uint8_t *data;
    uint32_t len;
} tail_src;

static int
tail_read(void *ctx, uint32_t off, uint32_t len, uint8_t *dst)
{
    const tail_src *s = (const tail_src *)ctx;

    REQUIRE(off <= s->len && len <= s->len - off);
    memcpy(dst, s->data + off, len);
    return 0;
}

static void
control(fp_capture *c, uint32_t code, const uint8_t *in, uint32_t len)
{
    fp_request req;
    fp_bpf_insn *prog = NULL;
    uint8_t *mem = NULL;

    if (fp_request_parse(code, in, len, len, &req) != FP_REQ_OK)
        return;
    switch (code) {
    case FP_IOCTL_SET_BPF:
        if (req.insn_count != 0) {
            prog = (fp_bpf_insn *)malloc(len);
            REQUIRE(prog != NULL);
            memcpy(prog, in, len);
            if (!fp_bpf_validate(prog, req.insn_count)) {
                free(prog);
                prog = NULL;
            }
        }
        free(fp_capture_set_filter(c, prog, req.insn_count));
        break;
    case FP_IOCTL_SET_BUFFER:
        REQUIRE(req.value <= FP_MAX_BUFFER_SIZE);
        /* Small, so that it wraps and overflows. */
        req.value %= 700;
        if (req.value != 0) {
            mem = (uint8_t *)malloc(req.value);
            REQUIRE(mem != NULL);
        }
        free(fp_capture_set_buffer(c, mem, req.value));
        break;
    case FP_IOCTL_SET_MIN_TO_COPY:
        fp_capture_set_min_to_copy(c, req.value);
        break;
    default:
        break;
    }
}

static void
read_some(fp_capture *c, uint32_t len, uint32_t budget)
{
    uint8_t *out = (uint8_t *)malloc((len != 0) ? len : 1);
    uint32_t done = 0, n, pos;
    uint32_t before = fp_ring_used(&c->ring);
    fp_rec_hdr hdr;

    REQUIRE(out != NULL);
    while ((n = fp_capture_read(c, out, len, done, budget)) != 0) {
        REQUIRE(n <= len - done);
        done += n;
    }

    /* A read of a nonempty buffer makes progress if a header fits. */
    REQUIRE(before == 0 || len < FP_REC_HDRLEN || done != 0);

    /* The result parses the way libpcap does it. */
    for (pos = 0; pos < done; pos += fp_rec_size(hdr.caplen)) {
        REQUIRE(done - pos >= FP_REC_HDRLEN);
        memcpy(&hdr, out + pos, sizeof(hdr));
        REQUIRE(hdr.hdrlen == FP_REC_HDRLEN && hdr.pad == 0);
        REQUIRE(hdr.caplen <= hdr.datalen);
        REQUIRE(hdr.caplen <= done - pos - FP_REC_HDRLEN);
    }
    REQUIRE(pos == done);
    free(out);
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fp_capture c;
    fp_bpf_pkt pkt;
    tail_src src;
    uint32_t len, seen = 0;
    uint8_t op, arg;

    fp_capture_init(&c);

    while (size >= 4) {
        op = data[0];
        arg = data[1];
        len = (uint32_t)data[2] | ((uint32_t)data[3] << 8);
        data += 4;
        size -= 4;

        switch (op % 4) {
        case 0:
            if (len > size)
                len = (uint32_t)size;
            control(&c, codes[arg % 8], (len != 0) ? data : NULL, len);
            data += len;
            size -= len;
            break;
        case 1:
            read_some(&c, len % 1500, (uint32_t)arg + 1);
            break;
        default:
            if (len > size)
                len = (uint32_t)size;
            src.data = data;
            src.len = len;
            memset(&pkt, 0, sizeof(pkt));
            pkt.caplen = len;
            pkt.wirelen = len + (arg & 1);
            pkt.head_len = (len != 0) ? arg % (len + 1) : 0;
            pkt.head = (pkt.head_len != 0) ? data : NULL;
            pkt.load = tail_read;
            pkt.ctx = &src;
            seen = c.received;
            fp_capture_packet(&c, &pkt, 1, 2);
            REQUIRE(c.received == seen + 1);
            data += len;
            size -= len;
            break;
        }
        REQUIRE(c.captured + c.dropped <= c.received);
        REQUIRE(!fp_capture_ready(&c) || fp_ring_used(&c.ring) != 0);
        REQUIRE(fp_ring_used(&c.ring) <= c.ring.size);
        /* A full buffer always wakes the reader. */
        REQUIRE(c.ring.size == 0 || fp_ring_used(&c.ring) < c.ring.size || fp_capture_ready(&c));
    }

    free(fp_capture_set_filter(&c, NULL, 0));
    free(fp_capture_set_buffer(&c, NULL, 0));
    return 0;
}

#ifdef FP_FUZZ_STANDALONE
static uint64_t state = 0x13198a2e03707344ull;

static uint32_t
rnd(uint32_t n)
{
    state ^= state >> 12;
    state ^= state << 25;
    state ^= state >> 27;
    return (uint32_t)((state * 0x2545f4914f6cdd1dull) >> 32) % n;
}

int
main(void)
{
    static const uint8_t in_len[8] = { 0, 0, 16, 8, 4, 4, 8, 0 };
    static uint8_t buf[4096];
    unsigned iter, ops;
    size_t size;
    uint32_t len, i;
    uint8_t *p;

    /* Mostly well-formed operations, so that deep states are reached. */
    for (iter = 0; iter < 60000; iter++) {
        size = 0;
        for (ops = rnd(40); ops != 0 && sizeof(buf) - size > 260; ops--) {
            p = buf + size;
            p[0] = (uint8_t)rnd(4);
            p[1] = (uint8_t)rnd(256);
            len = (p[0] == 0 && rnd(8) != 0) ? in_len[p[1] % 8] : rnd(256);
            p[2] = (uint8_t)len;
            p[3] = (p[0] == 1) ? (uint8_t)rnd(6) : 0;
            size += 4;
            if (p[0] == 1)
                continue;
            for (i = 0; i < len; i++)
                p[4 + i] = (uint8_t)rnd(256);
            if (p[0] == 0 && p[1] % 8 == 3 && len == 8 && rnd(4) != 0) {
                /* ret #k with a random snapshot length */
                p[4] = 0x06;
                p[5] = 0;
                p[9] = 0;
                p[10] = 0;
                p[11] = 0;
            }
            size += len;
        }
        (void)LLVMFuzzerTestOneInput(buf, size);
    }
    printf("fuzz_capture smoke: ok\n");
    return 0;
}
#endif
