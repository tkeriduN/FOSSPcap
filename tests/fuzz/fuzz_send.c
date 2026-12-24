/*
 * Fuzz target for send queues, the send gate and packets inside the computer.
 *
 * The input is walked as a send queue, the way Packet.dll does it, then used as
 * a list of operations on a gate that is compared with a plain model, and last
 * checked as a packet for this computer.
 *
 * See fuzz_core.c for FP_FUZZ_STANDALONE.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <stdio.h>
#include <stdlib.h>

#include "loopback.h"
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

static void
check_loopback(const uint8_t *data, uint32_t size)
{
    fp_loop_dest dest;
    const uint8_t *ip = data + FP_LOOP_HDRLEN;

    if (!fp_loop_check(data, size, &dest))
        return;
    REQUIRE(size <= FP_LOOP_MAX_FRAME);
    if (dest.family == FP_LOOP_IPV4) {
        REQUIRE(ip[0] >= 0x45 && ip[0] <= 0x4f && ip[2] * 256u + ip[3] == size - FP_LOOP_HDRLEN);
        REQUIRE(size >= FP_LOOP_HDRLEN + (ip[0] & 15u) * 4);
        REQUIRE(memcmp(dest.address, ip + 16, 4) == 0 && dest.loopback == (ip[16] == 127));
    } else {
        REQUIRE(dest.family == FP_LOOP_IPV6 && ip[0] >> 4 == 6);
        REQUIRE(size == FP_LOOP_HDRLEN + 40 + ip[4] * 256u + ip[5]);
        REQUIRE(memcmp(dest.address, ip + 24, 16) == 0);
    }
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size > 0x100000)
        return 0;
    walk_queue(data, (uint32_t)size);
    run_gate(data, (uint32_t)size);
    check_loopback(data, (uint32_t)size);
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
        /* And now and then a plausible packet for this computer. */
        if (size >= 44 && rnd(4) == 0) {
            memset(buf, 0, 8);
            buf[0] = (rnd(2) == 0) ? FP_LOOP_IPV4 : FP_LOOP_IPV6;
            buf[4] = (buf[0] == FP_LOOP_IPV4) ? (uint8_t)(0x40 + rnd(16)) : 0x60;
            len = size - ((buf[0] == FP_LOOP_IPV4) ? 4 : 44);
            i = (buf[0] == FP_LOOP_IPV4) ? 6 : 8;
            buf[i] = (uint8_t)(len >> 8);
            buf[i + 1] = (uint8_t)len;
        }
        (void)LLVMFuzzerTestOneInput(buf, size);
        free(buf);
    }
    printf("fuzz_send smoke: ok\n");
    return 0;
}
#endif
