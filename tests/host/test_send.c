/*
 * Unit tests for frame checks, the send gate and send queues.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <stdlib.h>

#include "send.h"
#include "sendqueue.h"
#include "test_util.h"

static void
test_check(void)
{
    CHECK_EQ(fp_send_check(0, 1500), FP_SEND_SHORT);
    CHECK_EQ(fp_send_check(13, 1500), FP_SEND_SHORT);
    CHECK_EQ(fp_send_check(14, 1500), FP_SEND_OK);
    CHECK_EQ(fp_send_check(1514, 1500), FP_SEND_OK);
    CHECK_EQ(fp_send_check(1515, 1500), FP_SEND_LONG);
    CHECK_EQ(fp_send_check(9014, 9000), FP_SEND_OK);
    CHECK_EQ(fp_send_check(9015, 9000), FP_SEND_LONG);

    /* An adapter without a usable MTU, and ones that claim too much. */
    CHECK_EQ(fp_send_check(14, 0), FP_SEND_OK);
    CHECK_EQ(fp_send_check(15, 0), FP_SEND_LONG);
    CHECK_EQ(fp_send_check(FP_SEND_MAX_FRAME, UINT32_MAX), FP_SEND_OK);
    CHECK_EQ(fp_send_check(FP_SEND_MAX_FRAME + 1, UINT32_MAX), FP_SEND_LONG);
    CHECK_EQ(fp_send_check(UINT32_MAX, UINT32_MAX), FP_SEND_LONG);
}

static void
test_gate(void)
{
    fp_gate g;

    /* Closed until it is opened. */
    fp_gate_init(&g, 2);
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_CLOSED);
    CHECK(fp_gate_close(&g));

    fp_gate_open(&g);
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_ENTERED);
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_ENTERED);
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_FULL);
    CHECK_EQ(g.count, 2);

    /* While it is open nobody waits, so nobody is to be woken. */
    CHECK(!fp_gate_leave(&g, 2));
    CHECK_EQ(g.count, 0);

    /* Holding is possible at the limit and after closing. */
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_ENTERED);
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_ENTERED);
    fp_gate_hold(&g);
    CHECK_EQ(g.count, 3);
    CHECK(!fp_gate_close(&g));
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_CLOSED);
    fp_gate_hold(&g);
    CHECK_EQ(g.count, 4);

    /* Only the last one out reports it. */
    CHECK(!fp_gate_leave(&g, 1));
    CHECK(!fp_gate_leave(&g, 2));
    CHECK(fp_gate_leave(&g, 1));

    /* It can be used again. */
    fp_gate_open(&g);
    CHECK_EQ(fp_gate_enter(&g), FP_GATE_ENTERED);
    CHECK(!fp_gate_leave(&g, 1));
    CHECK(fp_gate_close(&g));
}

/* Appends a record the way pcap_sendqueue_queue() does. */
static uint32_t
put(uint8_t *queue, uint32_t off, int32_t sec, int32_t usec, uint32_t caplen, uint32_t len)
{
    uint32_t i;

    memcpy(queue + off, &sec, 4);
    memcpy(queue + off + 4, &usec, 4);
    memcpy(queue + off + 8, &caplen, 4);
    memcpy(queue + off + 12, &len, 4);
    for (i = 0; i < caplen; i++)
        queue[off + 16 + i] = (uint8_t)(off + i);
    return off + 16 + caplen;
}

static void
test_queue(void)
{
    uint8_t buf[256], *exact;
    uint32_t size, second, third, cut, bad;
    fp_sendq_rec rec;

    /* An odd length in the first record leaves the others unaligned. */
    second = put(buf, 0, 100, 999999, 61, 1000);
    third = put(buf, second, 101, 1, 0, 0);
    size = put(buf, third, -1, -2, 14, 14);

    CHECK_EQ(fp_sendq_next(buf, size, 0, &rec), second);
    CHECK_EQ(rec.len, 61);
    CHECK(rec.data == buf + 16);
    CHECK_EQ(rec.tv_sec, 100);
    CHECK_EQ(rec.tv_usec, 999999);
    CHECK_EQ(fp_sendq_next(buf, size, second, &rec), third);
    CHECK_EQ(rec.len, 0);
    CHECK_EQ(fp_sendq_next(buf, size, third, &rec), size);
    CHECK_EQ(rec.len, 14);
    CHECK(rec.data == buf + third + 16);
    CHECK(rec.tv_sec == -1 && rec.tv_usec == -2);

    /* The last record may be an empty one. */
    CHECK_EQ(fp_sendq_next(buf, third, second, &rec), third);
    CHECK_EQ(rec.len, 0);

    /* Nothing at or after the end. */
    CHECK_EQ(fp_sendq_next(buf, size, size, &rec), 0);
    CHECK_EQ(fp_sendq_next(buf, size, size + 1, &rec), 0);
    CHECK_EQ(fp_sendq_next(buf, size, UINT32_MAX, &rec), 0);
    CHECK_EQ(fp_sendq_next(NULL, 0, 0, &rec), 0);
    CHECK(rec.data == NULL && rec.len == 0);

    /* Every truncation; an exact allocation lets ASan see a read too far. */
    for (cut = 1; cut < second; cut++) {
        exact = (uint8_t *)malloc(cut);
        CHECK(exact != NULL);
        if (exact == NULL)
            return;
        memcpy(exact, buf, cut);
        CHECK_EQ(fp_sendq_next(exact, cut, 0, &rec), 0);
        CHECK(rec.data == NULL && rec.len == 0);
        free(exact);
    }

    /* Lengths that point outside, also when the sum would wrap around. */
    bad = size - 16 + 1;
    memcpy(buf + 8, &bad, 4);
    CHECK_EQ(fp_sendq_next(buf, size, 0, &rec), 0);
    bad--;
    memcpy(buf + 8, &bad, 4);
    CHECK_EQ(fp_sendq_next(buf, size, 0, &rec), size);
    for (bad = UINT32_MAX; bad > UINT32_MAX - 40; bad--) {
        memcpy(buf + 8, &bad, 4);
        CHECK_EQ(fp_sendq_next(buf, size, 0, &rec), 0);
    }
}

static uint64_t
delay(int32_t sec1, int32_t usec1, int32_t sec2, int32_t usec2)
{
    fp_sendq_rec a, b;

    memset(&a, 0, sizeof(a));
    memset(&b, 0, sizeof(b));
    a.tv_sec = sec1;
    a.tv_usec = usec1;
    b.tv_sec = sec2;
    b.tv_usec = usec2;
    return fp_sendq_delay(&a, &b);
}

static void
test_delay(void)
{
    CHECK_EQ(delay(5, 10, 5, 10), 0);
    CHECK_EQ(delay(5, 10, 5, 11), 1);
    CHECK_EQ(delay(5, 999999, 6, 0), 1);
    CHECK_EQ(delay(5, 0, 7, 500000), 2500000);
    CHECK_EQ(delay(0, 0, 0, 3000000), 3000000);
    CHECK_EQ(delay(-1, 0, 1, 0), 2000000);

    /* Backwards. */
    CHECK_EQ(delay(5, 11, 5, 10), 0);
    CHECK_EQ(delay(6, 0, 5, 999999), 0);
    CHECK_EQ(delay(1, 0, -1, 0), 0);

    /* The extremes do not overflow. */
    CHECK_EQ(delay(INT32_MIN, INT32_MIN, INT32_MAX, INT32_MAX),
             0xffffffffull * 1000000u + 0xffffffffull);
    CHECK_EQ(delay(INT32_MAX, INT32_MAX, INT32_MIN, INT32_MIN), 0);
}

int
main(void)
{
    test_check();
    test_gate();
    test_queue();
    test_delay();
    return fp_test_result("test_send");
}
