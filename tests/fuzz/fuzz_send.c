/*
 * Fuzz target for send queues and the send gate.
 *
 * The input is walked as a send queue, the way Packet.dll does it, and then
 * used as a list of operations on a gate that is compared with a plain model.
 *
 * See fuzz_core.c for FP_FUZZ_STANDALONE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <stdio.h>
#include <stdlib.h>

#include "send.h"
#include "sendqueue.h"

#define REQUIRE(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #cond); \
            abort(); \
        } \
    } while (0)

static void
walk_queue(const uint8_t *data, uint32_t size)
{
    fp_sendq_rec first, rec;
    uint32_t off, next, i;
    unsigned sum = 0;

    memset(&first, 0, sizeof(first));
    for (off = 0; off < size; off = next) {
        next = fp_sendq_next(data, size, off, &rec);
        if (next == 0) {
            REQUIRE(rec.data == NULL && rec.len == 0);
            break;
        }
        REQUIRE(next > off && next <= size);
        REQUIRE(rec.data == data + off + FP_SENDQ_HDRLEN);
        REQUIRE(rec.len == next - off - FP_SENDQ_HDRLEN);
        for (i = 0; i < rec.len; i++)
            sum += rec.data[i];
        if (off == 0)
            first = rec;
        REQUIRE(fp_sendq_delay(&first, &rec) == 0 || fp_sendq_delay(&rec, &first) == 0);
        if (fp_send_check(rec.len, sum) == FP_SEND_OK)
            REQUIRE(rec.len >= FP_ETH_HDRLEN && rec.len <= FP_SEND_MAX_FRAME);
    }
}

static void
run_gate(const uint8_t *data, uint32_t size)
{
    fp_gate g;
    uint32_t count = 0, n, i;
    int open = 0;
    fp_gate_result want;

    fp_gate_init(&g, 5);
    for (i = 0; i < size; i++) {
        switch (data[i] & 7) {
        case 0:
            fp_gate_open(&g);
            open = 1;
            break;
        case 1:
            open = 0;
            REQUIRE(fp_gate_close(&g) == (count == 0));
            break;
        case 2:
        case 3:
        case 4:
            want = !open ? FP_GATE_CLOSED : (count >= 5) ? FP_GATE_FULL : FP_GATE_ENTERED;
            REQUIRE(fp_gate_enter(&g) == want);
            if (want == FP_GATE_ENTERED)
                count++;
            break;
        case 5:
            if (count != 0) {
                fp_gate_hold(&g);
                count++;
            }
            break;
        default:
            if (count != 0) {
                n = 1 + (uint32_t)(data[i] >> 3) % count;
                count -= n;
                REQUIRE(fp_gate_leave(&g, n) == (!open && count == 0));
            }
            break;
        }
        REQUIRE(g.count == count);
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 0x100000)
        return 0;
    walk_queue(data, (uint32_t)size);
    run_gate(data, (uint32_t)size);
    return 0;
}

#ifdef FP_FUZZ_STANDALONE
static uint64_t state = 0xa4093822299f31d0ull;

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
    uint8_t *buf;
    unsigned iter;
    uint32_t size, i, off, len;

    for (iter = 0; iter < 200000; iter++) {
        /* Allocated anew, so that ASan notices reads past the end. */
        size = rnd(300);
        buf = (uint8_t *)malloc((size != 0) ? size : 1);
        REQUIRE(buf != NULL);
        for (i = 0; i < size; i++)
            buf[i] = (uint8_t)rnd(256);
        /* Mostly plausible record lengths. */
        for (off = 0; size - off >= FP_SENDQ_HDRLEN && rnd(8) != 0; off += FP_SENDQ_HDRLEN + len) {
            len = rnd(size - off - FP_SENDQ_HDRLEN + 1);
            memcpy(buf + off + 8, &len, sizeof(len));
        }
        (void)LLVMFuzzerTestOneInput(buf, size);
        free(buf);
    }
    printf("fuzz_send smoke: ok\n");
    return 0;
}
#endif
