/*
 * Unit tests for the capture state: filtering, counters, wake-up policy and
 * reads that are split into several steps.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "capture.h"
#include "test_util.h"

#include <stdlib.h>

#define STMT(c, v)         { (uint16_t)(c), 0, 0, (uint32_t)(v) }
#define JUMP(c, v, jt, jf) { (uint16_t)(c), (jt), (jf), (uint32_t)(v) }

/* Accepts 'snap' bytes of packets whose first byte is 1, rejects others. */
static fp_bpf_insn first_is_one[] = {
    STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_ABS, 0),
    JUMP(FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K, 1, 0, 1),
    STMT(FP_BPF_RET | FP_BPF_K, 6),
    STMT(FP_BPF_RET | FP_BPF_K, 0),
};

/* Offers a packet whose first 'split' bytes are contiguous. */
static void
offer(fp_capture *c, const uint8_t *data, uint32_t len, uint32_t wirelen, uint32_t split, int32_t sec)
{
    fp_flat_src src;
    fp_bpf_pkt pkt;

    memset(&src, 0, sizeof(src));
    src.data = data + split;
    src.base = split;
    src.len = len - split;

    memset(&pkt, 0, sizeof(pkt));
    pkt.head = (split != 0) ? data : NULL;
    pkt.head_len = split;
    pkt.caplen = len;
    pkt.wirelen = wirelen;
    pkt.load = (split != len) ? fp_flat_read : NULL;
    pkt.ctx = &src;
    fp_capture_packet(c, &pkt, sec, 0);
}

static void
test_filter_and_counters(void)
{
    static const uint8_t yes[10] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10 };
    static const uint8_t no[10] = { 9 };
    uint8_t mem[64], out[128];
    uint32_t split;
    fp_rec_hdr hdr;
    fp_capture c;

    CHECK(fp_bpf_validate(first_is_one, 4));

    /* No buffer: packets are counted and lost, and nobody is woken. */
    fp_capture_init(&c);
    offer(&c, yes, 10, 10, 10, 1);
    CHECK_EQ(c.received, 1);
    CHECK_EQ(c.dropped, 1);
    CHECK_EQ(c.captured, 0);
    CHECK(!fp_capture_ready(&c));
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 0);

    /* A new buffer restarts the counters. */
    CHECK(fp_capture_set_buffer(&c, mem, sizeof(mem)) == NULL);
    CHECK_EQ(c.received, 0);
    CHECK_EQ(c.dropped, 0);

    /* No filter: the whole packet, at every split point. */
    for (split = 0; split <= 10; split++) {
        offer(&c, yes, 10, 1500, split, 7);
        CHECK(fp_capture_ready(&c));
        CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 32);
        CHECK(!fp_capture_ready(&c));
        memcpy(&hdr, out, sizeof(hdr));
        CHECK_EQ(hdr.tv_sec, 7);
        CHECK_EQ(hdr.caplen, 10);
        CHECK_EQ(hdr.datalen, 1500);
        CHECK(memcmp(out + 20, yes, 10) == 0);
    }
    CHECK_EQ(c.received, 11);
    CHECK_EQ(c.captured, 11);

    /* Installing a filter discards what is buffered and restarts counters. */
    offer(&c, no, 10, 10, 10, 1);
    CHECK(fp_capture_set_filter(&c, first_is_one, 4) == NULL);
    CHECK_EQ(c.received, 0);
    CHECK_EQ(c.captured, 0);
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 0);

    /* The filter rejects, and shortens what it accepts. */
    offer(&c, no, 10, 10, 3, 1);
    CHECK(!fp_capture_ready(&c));
    for (split = 0; split <= 10; split++) {
        offer(&c, yes, 10, 10, split, 2);
        CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 28);
        memcpy(&hdr, out, sizeof(hdr));
        CHECK_EQ(hdr.caplen, 6);
        CHECK_EQ(hdr.datalen, 10);
        CHECK(memcmp(out + 20, yes, 6) == 0);
    }
    CHECK_EQ(c.received, 12);
    CHECK_EQ(c.captured, 11);
    CHECK_EQ(c.dropped, 0);

    /* A filter that accepts more than there is. */
    offer(&c, yes, 3, 3, 3, 2);
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 24);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.caplen, 3);

    /* Removing the filter hands it back and accepts everything again. */
    CHECK(fp_capture_set_filter(&c, NULL, 4) == first_is_one);
    CHECK_EQ(c.prog_len, 0);
    offer(&c, no, 10, 10, 10, 1);
    CHECK(fp_capture_ready(&c));

    /* So does replacing the buffer, which again empties it. */
    CHECK(fp_capture_set_buffer(&c, NULL, 0) == mem);
    CHECK(!fp_capture_ready(&c));
}

static void
test_failing_source(void)
{
    static const uint8_t data[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    uint8_t mem[64];
    fp_flat_src src;
    fp_bpf_pkt pkt;
    fp_capture c;

    fp_capture_init(&c);
    (void)fp_capture_set_buffer(&c, mem, sizeof(mem));

    memset(&src, 0, sizeof(src));
    src.data = data + 4;
    src.base = 4;
    src.len = 4;
    src.fail = 1;
    memset(&pkt, 0, sizeof(pkt));
    pkt.head = data;
    pkt.head_len = 4;
    pkt.caplen = 8;
    pkt.wirelen = 8;
    pkt.load = fp_flat_read;
    pkt.ctx = &src;
    fp_capture_packet(&c, &pkt, 0, 0);
    CHECK_EQ(c.dropped, 1);
    CHECK_EQ(c.captured, 0);
    CHECK(!fp_capture_ready(&c));

    /* No load function although bytes are missing: lost, not a crash. */
    pkt.load = NULL;
    fp_capture_packet(&c, &pkt, 0, 0);
    CHECK_EQ(c.dropped, 2);
    CHECK_EQ(fp_ring_used(&c.ring), 0);
}

static void
test_wakeup(void)
{
    static const uint8_t data[12] = { 1 };
    static const uint8_t big[300] = { 1 };
    uint8_t mem[320], out[320];
    fp_capture c;
    int i;

    fp_capture_init(&c);
    (void)fp_capture_set_buffer(&c, mem, sizeof(mem));

    /* 0: any packet. Records are 32 bytes here. */
    offer(&c, data, 12, 12, 12, 1);
    CHECK(fp_capture_ready(&c));

    /* Exactly at the threshold, and one byte above it. */
    fp_capture_set_min_to_copy(&c, 64);
    CHECK(!fp_capture_ready(&c));
    offer(&c, data, 12, 12, 12, 1);
    CHECK(fp_capture_ready(&c));
    fp_capture_set_min_to_copy(&c, 65);
    CHECK(!fp_capture_ready(&c));

    /* A read below the threshold (after a timeout) still returns the data. */
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 64);

    /* A threshold beyond the buffer acts as half the buffer: 160 bytes. */
    fp_capture_set_min_to_copy(&c, UINT32_MAX);
    for (i = 0; i < 4; i++)
        offer(&c, data, 12, 12, 12, 1);
    CHECK(!fp_capture_ready(&c));
    offer(&c, data, 12, 12, 12, 1);
    CHECK(fp_capture_ready(&c));
    fp_capture_set_min_to_copy(&c, 161);
    CHECK(fp_capture_ready(&c));

    /* A packet that does not fit wakes the reader whatever the threshold. */
    (void)fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX);
    offer(&c, data, 12, 12, 12, 1);
    CHECK(!fp_capture_ready(&c));
    offer(&c, big, 300, 300, 300, 2);
    CHECK_EQ(c.dropped, 1);
    CHECK(fp_capture_ready(&c));
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, UINT32_MAX), 32);

    /* That state ends with the read. */
    offer(&c, data, 12, 12, 12, 1);
    CHECK(!fp_capture_ready(&c));
}

static void
test_split_read(void)
{
    static const uint8_t data[200] = { 1 };
    uint8_t mem[1024], out[256];
    fp_rec_hdr hdr;
    fp_capture c;

    fp_capture_init(&c);
    (void)fp_capture_set_buffer(&c, mem, sizeof(mem));

    /* One read in steps: 32 + 32, then a 220-byte record that must wait. */
    offer(&c, data, 12, 12, 12, 1);
    offer(&c, data, 12, 12, 12, 2);
    offer(&c, data, 200, 200, 200, 3);
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, 1), 32);
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 32, 1), 32);
    memcpy(&hdr, out + 32, sizeof(hdr));
    CHECK_EQ(hdr.tv_sec, 2);
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 64, 1), 0);
    CHECK_EQ(fp_ring_used(&c.ring), 220); /* not shortened */

    /* The next read has room for it. */
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), 0, 1), 220);

    /* Too big for any read of this size: shortened instead of stuck. */
    offer(&c, data, 200, 200, 200, 4);
    CHECK_EQ(fp_capture_read(&c, out, 100, 0, UINT32_MAX), 100);
    memcpy(&hdr, out, sizeof(hdr));
    CHECK_EQ(hdr.caplen, 80);
    CHECK_EQ(hdr.datalen, 200);
    CHECK_EQ(fp_ring_used(&c.ring), 0);

    /* No room even for a header: the packet stays. */
    offer(&c, data, 200, 200, 200, 5);
    CHECK_EQ(fp_capture_read(&c, out, 19, 0, UINT32_MAX), 0);
    CHECK_EQ(fp_capture_read(&c, out, 0, 0, UINT32_MAX), 0);
    CHECK_EQ(fp_ring_used(&c.ring), 220);

    /* A read that is already full. */
    CHECK_EQ(fp_capture_read(&c, out, sizeof(out), sizeof(out), UINT32_MAX), 0);
}

int
main(void)
{
    test_filter_and_counters();
    test_failing_source();
    test_wakeup();
    test_split_read();
    return fp_test_result("test_capture");
}
