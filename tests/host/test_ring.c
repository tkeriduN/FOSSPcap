/*
 * Unit tests for the capture ring buffer and record format.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "ring.h"
#include "test_util.h"

#include <stdlib.h>

/* Stores a record whose data bytes are data[0..caplen-1]. */
static int
put(fp_ring *r, const uint8_t *data, uint32_t caplen, uint32_t datalen, int32_t sec)
{
    fp_rec_hdr hdr;
    fp_flat_src src;

    memset(&src, 0, sizeof(src));
    src.data = data;
    src.len = caplen;
    fp_rec_hdr_init(&hdr, sec, 0, caplen, datalen);
    return fp_ring_put(r, &hdr, fp_flat_read, &src);
}

static void
test_record_format(void)
{
    fp_rec_hdr hdr;

    CHECK_EQ(fp_rec_size(0), 20);
    CHECK_EQ(fp_rec_size(1), 24);
    CHECK_EQ(fp_rec_size(4), 24);
    CHECK_EQ(fp_rec_size(5), 28);
    CHECK_EQ(fp_rec_size(1514), 1536);
    CHECK_EQ(fp_rec_size(FP_REC_MAX_CAPLEN + 1), 0);
    CHECK_EQ(fp_rec_size(UINT32_MAX), 0);

    memset(&hdr, 0xaa, sizeof(hdr));
    fp_rec_hdr_init(&hdr, 1, 2, 3, 4);
    CHECK_EQ(hdr.tv_sec, 1);
    CHECK_EQ(hdr.tv_usec, 2);
    CHECK_EQ(hdr.caplen, 3);
    CHECK_EQ(hdr.datalen, 4);
    CHECK_EQ(hdr.hdrlen, 20);
    CHECK_EQ(hdr.pad, 0);

    /* Field offsets are the binary interface that libpcap parses. */
    CHECK_EQ(offsetof(fp_rec_hdr, tv_sec), 0);
    CHECK_EQ(offsetof(fp_rec_hdr, tv_usec), 4);
    CHECK_EQ(offsetof(fp_rec_hdr, caplen), 8);
    CHECK_EQ(offsetof(fp_rec_hdr, datalen), 12);
    CHECK_EQ(offsetof(fp_rec_hdr, hdrlen), 16);
}

static void
test_put_get(void)
{
    static const uint8_t data[5] = { 1, 2, 3, 4, 5 };
    uint8_t mem[128], out[128];
    fp_rec_hdr hdr;
    fp_ring r;

    /* Stale bytes in the buffer must never appear in a record's padding. */
    memset(mem, 0xaa, sizeof(mem));
    fp_ring_init(&r, mem, sizeof(mem));

    CHECK_EQ(fp_ring_used(&r), 0);
    CHECK_EQ(fp_ring_next_size(&r), 0);
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), UINT32_MAX), 0);

    CHECK_EQ(put(&r, data, 5, 1500, 42), FP_RING_OK);
    CHECK_EQ(fp_ring_used(&r), 28);
    CHECK_EQ(fp_ring_next_size(&r), 28);

    memset(out, 0xbb, sizeof(out));
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), UINT32_MAX), 28);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.tv_sec, 42);
    CHECK_EQ(hdr.caplen, 5);
    CHECK_EQ(hdr.datalen, 1500);
    CHECK_EQ(hdr.hdrlen, 20);
    CHECK_EQ(hdr.pad, 0);
    CHECK(memcmp(out + 20, data, 5) == 0);
    CHECK_EQ(out[25], 0);
    CHECK_EQ(out[26], 0);
    CHECK_EQ(out[27], 0);
    CHECK_EQ(out[28], 0xbb); /* nothing written past the record */
    CHECK_EQ(fp_ring_used(&r), 0);

    /* A record with no data at all. */
    CHECK_EQ(put(&r, data, 0, 60, 1), FP_RING_OK);
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), UINT32_MAX), 20);
}

static void
test_limits(void)
{
    static const uint8_t data[64] = {0};
    uint8_t mem[64], out[64];
    fp_rec_hdr hdr;
    fp_flat_src src;
    fp_ring r;

    fp_ring_init(&r, mem, sizeof(mem));

    /* 64 bytes hold exactly two 32-byte records. */
    CHECK_EQ(put(&r, data, 12, 12, 1), FP_RING_OK);
    CHECK_EQ(put(&r, data, 12, 12, 2), FP_RING_OK);
    CHECK_EQ(fp_ring_used(&r), 64);
    CHECK_EQ(put(&r, data, 0, 0, 3), FP_RING_FULL);
    CHECK_EQ(fp_ring_used(&r), 64);

    /* A destination too small for the oldest record gets nothing. */
    CHECK_EQ(fp_ring_get(&r, out, 31, UINT32_MAX), 0);
    CHECK_EQ(fp_ring_used(&r), 64);

    /* Room for one record only: the second stays. */
    CHECK_EQ(fp_ring_get(&r, out, 63, UINT32_MAX), 32);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.tv_sec, 1);
    CHECK_EQ(fp_ring_used(&r), 32);
    CHECK_EQ(fp_ring_get(&r, out, 64, UINT32_MAX), 32);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.tv_sec, 2);

    /* A record larger than the whole ring. */
    CHECK_EQ(put(&r, data, 64, 64, 1), FP_RING_FULL);

    /* Malformed headers. */
    fp_rec_hdr_init(&hdr, 0, 0, 4, 4);
    hdr.hdrlen = 24;
    memset(&src, 0, sizeof(src));
    src.data = data;
    src.len = 4;
    CHECK_EQ(fp_ring_put(&r, &hdr, fp_flat_read, &src), FP_RING_EINVAL);
    fp_rec_hdr_init(&hdr, 0, 0, FP_REC_MAX_CAPLEN + 1, 0);
    CHECK_EQ(fp_ring_put(&r, &hdr, fp_flat_read, &src), FP_RING_EINVAL);
    fp_rec_hdr_init(&hdr, 0, 0, 4, 4);
    CHECK_EQ(fp_ring_put(&r, &hdr, NULL, NULL), FP_RING_EINVAL);
    CHECK_EQ(fp_ring_used(&r), 0);

    /* A failing source leaves the ring as it was, and it keeps working. */
    CHECK_EQ(put(&r, data, 8, 8, 7), FP_RING_OK);
    src.fail = 1;
    fp_rec_hdr_init(&hdr, 9, 0, 4, 4);
    CHECK_EQ(fp_ring_put(&r, &hdr, fp_flat_read, &src), FP_RING_ESRC);
    CHECK_EQ(fp_ring_used(&r), 28);
    CHECK_EQ(put(&r, data, 8, 8, 8), FP_RING_OK);
    CHECK_EQ(fp_ring_get(&r, out, 64, UINT32_MAX), 56);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.tv_sec, 7);
    memcpy(&hdr, out + 28, sizeof(hdr));
    CHECK_EQ(hdr.tv_sec, 8);

    /* Caller's padding bytes do not reach the buffer. */
    fp_rec_hdr_init(&hdr, 0, 0, 0, 0);
    hdr.pad = 0xffff;
    CHECK_EQ(fp_ring_put(&r, &hdr, NULL, NULL), FP_RING_OK);
    CHECK_EQ(fp_ring_get(&r, out, 64, UINT32_MAX), 20);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.pad, 0);

    /* No buffer: everything is dropped, nothing crashes. */
    fp_ring_init(&r, NULL, 0);
    CHECK_EQ(put(&r, data, 0, 0, 1), FP_RING_FULL);
    CHECK_EQ(fp_ring_get(&r, out, 64, UINT32_MAX), 0);
    fp_ring_init(&r, mem, FP_RING_MAX_SIZE + 1);
    CHECK_EQ(put(&r, data, 0, 0, 1), FP_RING_FULL);

    /* Reset discards records. */
    fp_ring_init(&r, mem, sizeof(mem));
    CHECK_EQ(put(&r, data, 8, 8, 1), FP_RING_OK);
    fp_ring_reset(&r);
    CHECK_EQ(fp_ring_used(&r), 0);
    CHECK_EQ(fp_ring_get(&r, out, 64, UINT32_MAX), 0);
}

static void
test_budget(void)
{
    static const uint8_t data[12] = {0};
    uint8_t mem[128], out[128];
    fp_ring r;

    /* Four 32-byte records. */
    fp_ring_init(&r, mem, sizeof(mem));
    CHECK_EQ(put(&r, data, 12, 12, 1), FP_RING_OK);
    CHECK_EQ(put(&r, data, 12, 12, 2), FP_RING_OK);
    CHECK_EQ(put(&r, data, 12, 12, 3), FP_RING_OK);
    CHECK_EQ(put(&r, data, 12, 12, 4), FP_RING_OK);

    /* The budget is checked between records, never splitting one. */
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), 0), 0);
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), 1), 32);
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), 33), 64);
    CHECK_EQ(fp_ring_get(&r, out, sizeof(out), 32), 32);
    CHECK_EQ(fp_ring_used(&r), 0);
}

static void
test_get_short(void)
{
    static const uint8_t data[12] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12 };
    uint8_t mem[70], out[64];
    uint32_t dstlen, want, i;
    fp_rec_hdr hdr;
    fp_ring r;

    fp_ring_init(&r, mem, sizeof(mem));
    CHECK_EQ(fp_ring_get_short(&r, out, sizeof(out)), 0);

    /* Every destination size, at ring positions that keep wrapping around. */
    for (i = 0; i < 40; i++) {
        for (dstlen = 0; dstlen <= 40; dstlen++) {
            CHECK_EQ(put(&r, data, 11, 99, 5), FP_RING_OK);
            CHECK_EQ(put(&r, data, 5, 5, 6), FP_RING_OK);

            memset(out, 0xcc, sizeof(out));
            if (dstlen < 20) {
                CHECK_EQ(fp_ring_get_short(&r, out, dstlen), 0);
                CHECK_EQ(out[0], 0xcc);
                CHECK_EQ(fp_ring_used(&r), 60);
                fp_ring_reset(&r);
                continue;
            }
            want = (dstlen >= 32) ? 32 : dstlen & ~3u;
            CHECK_EQ(fp_ring_get_short(&r, out, dstlen), want);
            memcpy(&hdr, out, sizeof(hdr));
            CHECK_EQ(hdr.tv_sec, 5);
            CHECK_EQ(hdr.datalen, 99);
            CHECK_EQ(hdr.hdrlen, 20);
            CHECK_EQ(hdr.caplen, (want == 32) ? 11 : want - 20);
            CHECK(memcmp(out + 20, data, hdr.caplen) == 0);
            CHECK_EQ(out[want], 0xcc);

            /* The whole record is gone and the next one is intact. */
            CHECK_EQ(fp_ring_used(&r), 28);
            CHECK_EQ(fp_ring_get(&r, out, sizeof(out), UINT32_MAX), 28);
            memcpy(&hdr, out, sizeof(hdr));
            CHECK_EQ(hdr.tv_sec, 6);
            CHECK(memcmp(out + 20, data, 5) == 0);
        }
    }
}

/*
 * Random puts and gets checked against a trivially correct model: a flat byte
 * queue holding exactly the bytes that reads must return, in order. Ring sizes
 * that are not multiples of four make headers and data wrap at every offset.
 * The ring's memory is an exact-size heap block, so AddressSanitizer reports
 * any access outside it.
 */
static void
stress(uint32_t ring_size, uint64_t seed, unsigned rounds)
{
    enum { MODEL_MAX = 1 << 16, DATA_MAX = 200 };
    uint8_t *mem = (uint8_t *)malloc(ring_size);
    uint8_t *model = (uint8_t *)malloc(MODEL_MAX);
    uint8_t *out = (uint8_t *)malloc(MODEL_MAX);
    uint8_t data[DATA_MAX];
    uint32_t model_len = 0, i, caplen, total, want, got, n;
    unsigned round, stored = 0, dropped = 0;
    fp_rec_hdr hdr;
    fp_ring r;
    int rc;

    CHECK(mem != NULL && model != NULL && out != NULL);
    if (mem == NULL || model == NULL || out == NULL) {
        free(mem);
        free(model);
        free(out);
        return;
    }

    fp_rng_seed(seed);
    memset(mem, 0xaa, ring_size);
    fp_ring_init(&r, mem, ring_size);

    for (round = 0; round < rounds; round++) {
        if (fp_rnd_below(3) != 0) {
            caplen = fp_rnd_below(DATA_MAX + 1);
            for (i = 0; i < caplen; i++)
                data[i] = (uint8_t)fp_rnd();
            total = fp_rec_size(caplen);
            rc = put(&r, data, caplen, caplen + 7, (int32_t)round);
            if (total <= ring_size - model_len) {
                CHECK_EQ(rc, FP_RING_OK);
                fp_rec_hdr_init(&hdr, (int32_t)round, 0, caplen, caplen + 7);
                memcpy(model + model_len, &hdr, FP_REC_HDRLEN);
                memcpy(model + model_len + FP_REC_HDRLEN, data, caplen);
                memset(model + model_len + FP_REC_HDRLEN + caplen, 0, total - FP_REC_HDRLEN - caplen);
                model_len += total;
                stored++;
            } else {
                CHECK_EQ(rc, FP_RING_FULL);
                dropped++;
            }
        } else {
            /* Expected: as many whole records as fit in 'want' bytes. */
            want = fp_rnd_below(600);
            n = 0;
            while (n < model_len) {
                memcpy(&hdr, model + n, FP_REC_HDRLEN);
                total = fp_rec_size(hdr.caplen);
                if (total > want - n)
                    break;
                n += total;
            }
            memset(out, 0xcc, want + 1);
            got = fp_ring_get(&r, out, want, UINT32_MAX);
            CHECK_EQ(got, n);
            CHECK(memcmp(out, model, n) == 0);
            CHECK_EQ(out[got], 0xcc);
            memmove(model, model + n, model_len - n);
            model_len -= n;
        }
        CHECK_EQ(fp_ring_used(&r), model_len);
        if (fp_test_failures != 0)
            break;
    }

    /* Both outcomes must have been exercised for the test to mean anything. */
    CHECK(stored > 0);
    CHECK(dropped > 0);

    free(mem);
    free(model);
    free(out);
}

int
main(void)
{
    test_record_format();
    test_put_get();
    test_limits();
    test_budget();
    test_get_short();
    stress(257, 0x1001, 200000);
    stress(1024, 0x1002, 200000);
    stress(4099, 0x1003, 200000);
    return fp_test_result("test_ring");
}
