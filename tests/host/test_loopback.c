/*
 * Unit tests for packets inside the computer.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <stdlib.h>

#include "capture.h"
#include "loopback.h"
#include "test_util.h"

/* Checks an exact-size copy, so that ASan sees any over-read. */
static int
check(const uint8_t *data, uint32_t len, fp_loop_dest *dest)
{
    uint8_t *copy = (uint8_t *)malloc((len != 0) ? len : 1);
    int ok;

    if (copy == NULL)
        abort();
    memcpy(copy, data, len);
    ok = fp_loop_check(copy, len, dest);
    free(copy);
    return ok;
}

static void
put_family(uint8_t *p, uint32_t family)
{
    memcpy(p, &family, 4);
}

static void
test_check_ipv4(void)
{
    uint8_t p[4 + 60 + 8];
    fp_loop_dest dest;
    uint32_t len;

    memset(p, 0, sizeof(p));
    put_family(p, FP_LOOP_IPV4);
    p[4] = 0x45;
    p[7] = 28; /* total length */
    p[20] = 127;
    p[21] = 1;
    p[22] = 2;
    p[23] = 3;
    CHECK(check(p, 4 + 28, &dest));
    CHECK_EQ(dest.family, FP_LOOP_IPV4);
    CHECK(dest.loopback);
    CHECK(memcmp(dest.address, "\x7f\x01\x02\x03\0\0\0\0\0\0\0\0\0\0\0\0", 16) == 0);

    /* Every other length disagrees with the header. */
    for (len = 0; len <= sizeof(p); len++)
        CHECK_EQ(check(p, len, &dest), len == 4 + 28);

    /* Not a loopback address; whose it is remains to be found out. */
    p[20] = 126;
    CHECK(check(p, 4 + 28, &dest) && !dest.loopback && dest.address[0] == 126);
    p[20] = 128;
    CHECK(check(p, 4 + 28, &dest) && !dest.loopback);
    p[20] = 127;

    /* A bare header, and one with as many options as there can be. */
    p[7] = 20;
    CHECK(check(p, 4 + 20, &dest));
    p[4] = 0x4f;
    CHECK(!check(p, 4 + 20, &dest));
    p[7] = 59;
    CHECK(!check(p, 4 + 59, &dest));
    p[7] = 60;
    CHECK(check(p, 4 + 60, &dest));
    p[7] = 28;
    p[4] = 0x44; /* too short a header */
    CHECK(!check(p, 4 + 28, &dest));
    p[4] = 0x65; /* wrong version */
    CHECK(!check(p, 4 + 28, &dest));
    p[4] = 0x45;
    p[6] = 1; /* the high byte counts */
    CHECK(!check(p, 4 + 28, &dest));
    p[6] = 0;

    /* Other families: AF_INET6 of Windows, the wrong byte order, none. */
    put_family(p, 23);
    CHECK(!check(p, 4 + 28, &dest));
    put_family(p, FP_LOOP_IPV6);
    CHECK(!check(p, 4 + 28, &dest));
    put_family(p, 0x02000000);
    CHECK(!check(p, 4 + 28, &dest));
    put_family(p, 0);
    CHECK(!check(p, 4 + 28, &dest));
}

static void
test_check_options(void)
{
    static const struct {
        uint8_t options[8];
        int     ok;
    } cases[] = {
        {{0, 0, 0, 0, 0, 0, 0, 0}, 1},
        {{1, 1, 1, 1, 1, 1, 1, 1}, 1},
        {{1, 7, 7, 4, 0, 0, 0, 0}, 1},     /* record route */
        {{7, 8, 4, 131, 131, 131, 131, 131}, 1}, /* its data is not looked at */
        {{0, 131, 3, 4, 0, 0, 0, 0}, 1},   /* nothing counts after the end */
        {{131, 7, 4, 192, 0, 2, 1, 0}, 0}, /* loose source route */
        {{137, 7, 4, 192, 0, 2, 1, 0}, 0}, /* strict source route */
        {{1, 131, 7, 4, 192, 0, 2, 1}, 0},
        {{7, 3, 4, 137, 3, 4, 0, 0}, 0},
        {{1, 1, 1, 1, 1, 1, 1, 131}, 0},
        {{1, 1, 1, 1, 1, 1, 1, 7}, 0},     /* no length */
        {{7, 0, 0, 0, 0, 0, 0, 0}, 0},
        {{7, 1, 0, 0, 0, 0, 0, 0}, 0},
        {{7, 9, 4, 0, 0, 0, 0, 0}, 0},     /* past the end of the header */
        {{1, 1, 1, 1, 1, 1, 7, 2}, 1},
    };
    uint8_t p[4 + 28];
    fp_loop_dest dest;
    size_t i;

    memset(p, 0, sizeof(p));
    put_family(p, FP_LOOP_IPV4);
    p[4] = 0x47;
    p[7] = 28;
    p[20] = 127;
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        memcpy(p + 24, cases[i].options, 8);
        if (check(p, sizeof(p), &dest) != cases[i].ok) {
            fprintf(stderr, "options %u\n", (unsigned)i);
            CHECK(0);
        }
    }
}

static void
test_check_ipv6(void)
{
    uint8_t p[4 + 40 + 300];
    fp_loop_dest dest;
    uint32_t len, i;

    memset(p, 0, sizeof(p));
    put_family(p, FP_LOOP_IPV6);
    p[4] = 0x60;
    p[8] = 1; /* payload length 260 */
    p[9] = 4;
    p[4 + 39] = 1;
    CHECK(check(p, 4 + 40 + 260, &dest));
    CHECK_EQ(dest.family, FP_LOOP_IPV6);
    CHECK(dest.loopback);
    CHECK(memcmp(dest.address, "\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\1", 16) == 0);
    for (len = 0; len <= sizeof(p); len++)
        CHECK_EQ(check(p, len, &dest), len == 4 + 40 + 260);

    /* Any other bit makes it another address. */
    for (i = 0; i < 128; i++) {
        p[4 + 24 + i / 8] ^= (uint8_t)(1u << (i % 8));
        CHECK(check(p, 4 + 40 + 260, &dest) && !dest.loopback);
        CHECK(memcmp(dest.address, p + 4 + 24, 16) == 0);
        p[4 + 24 + i / 8] ^= (uint8_t)(1u << (i % 8));
    }

    /* No payload. */
    p[8] = p[9] = 0;
    CHECK(check(p, 4 + 40, &dest));
    CHECK(!check(p, 4 + 39, &dest));
    p[4] = 0x45;
    CHECK(!check(p, 4 + 40, &dest));
}

static void
test_check_longest(void)
{
    uint8_t *p = (uint8_t *)calloc(1, FP_LOOP_MAX_FRAME + 1);
    fp_loop_dest dest;

    if (p == NULL)
        abort();
    put_family(p, FP_LOOP_IPV6);
    p[4] = 0x60;
    p[8] = p[9] = 0xff;
    CHECK(fp_loop_check(p, FP_LOOP_MAX_FRAME, &dest));
    CHECK(!fp_loop_check(p, FP_LOOP_MAX_FRAME + 1, &dest));
    put_family(p, FP_LOOP_IPV4);
    p[4] = 0x45;
    p[6] = p[7] = 0xff;
    CHECK(fp_loop_check(p, 4 + 0xffff, &dest));
    CHECK(!fp_loop_check(p, 4 + 0x10000, &dest));
    free(p);
}

/*
 * A packet in any division between head and the rest must read as one with the
 * family in front, whether by a filter or by the capture.
 */
static void
test_wrap(void)
{
    uint8_t ip[300], want[304], ring[1024], out[512], *part;
    uint32_t round, len, head, off, n;
    fp_flat_src flat;
    fp_loop_src src;
    fp_bpf_pkt pkt;
    fp_bpf_insn load[2];
    fp_rec_hdr hdr;
    fp_capture c;

    for (round = 0; round < 20000; round++) {
        len = fp_rnd_below(sizeof(ip) + 1);
        head = (round % 4 == 0) ? 0 : fp_rnd_below(len + 1);
        for (n = 0; n < len; n++)
            ip[n] = (uint8_t)fp_rnd();
        put_family(want, FP_LOOP_IPV6);
        memcpy(want + 4, ip, len);

        /* Serves only what is not in the head, as the interface allows. */
        memset(&flat, 0, sizeof(flat));
        flat.data = ip + head;
        flat.base = head;
        flat.len = len - head;
        memset(&pkt, 0, sizeof(pkt));
        /* An exact-size copy: what lies after the head is not to be read there. */
        part = (uint8_t *)malloc((head != 0) ? head : 1);
        if (part == NULL)
            abort();
        memcpy(part, ip, head);
        pkt.head = (head != 0) ? part : NULL;
        pkt.head_len = head;
        pkt.caplen = len;
        pkt.wirelen = len + 7;
        pkt.load = (head == len) ? NULL : fp_flat_read;
        pkt.ctx = &flat;
        fp_loop_wrap(&pkt, FP_LOOP_IPV6, &src);
        CHECK_EQ(pkt.caplen, len + 4);
        CHECK_EQ(pkt.wirelen, len + 4 + 7);
        CHECK(pkt.head_len >= 4 && pkt.head_len <= pkt.caplen && pkt.head_len <= FP_LOOP_HEAD);

        fp_capture_init(&c);
        (void)fp_capture_set_buffer(&c, ring, sizeof(ring));
        fp_capture_packet(&c, &pkt, 1, 2);
        n = fp_capture_read(&c, out, sizeof(out), 0, sizeof(out));
        CHECK(n >= FP_REC_HDRLEN + len + 4);
        memcpy(&hdr, out, sizeof(hdr));
        CHECK_EQ(hdr.caplen, len + 4);
        CHECK(memcmp(out + FP_REC_HDRLEN, want, len + 4) == 0);

        /* A filter that returns a byte of the packet; 0 beyond the end. */
        off = fp_rnd_below(len + 10);
        memset(load, 0, sizeof(load));
        load[0].code = FP_BPF_LD | FP_BPF_B | FP_BPF_ABS;
        load[0].k = off;
        load[1].code = FP_BPF_RET | FP_BPF_A;
        CHECK_EQ(fp_bpf_run(load, 2, &pkt), (off < len + 4) ? want[off] : 0);
        free(part);
    }

    /* Lengths that would wrap around. */
    memset(&pkt, 0, sizeof(pkt));
    pkt.caplen = pkt.wirelen = UINT32_MAX - 3;
    fp_loop_wrap(&pkt, FP_LOOP_IPV4, &src);
    CHECK_EQ(pkt.caplen, UINT32_MAX);
    CHECK_EQ(pkt.wirelen, UINT32_MAX);
    pkt.caplen = UINT32_MAX - 4;
    fp_loop_wrap(&pkt, FP_LOOP_IPV4, &src);
    CHECK_EQ(pkt.caplen, UINT32_MAX);

    /* The head serves these bytes, so nobody may ask for them. */
    CHECK(pkt.load(pkt.ctx, 3, 1, out) != 0);

    /* Lengths that promise more than there is. */
    memset(&pkt, 0, sizeof(pkt));
    pkt.head = ip;
    pkt.head_len = 100;
    pkt.caplen = pkt.wirelen = 200;
    fp_loop_wrap(&pkt, FP_LOOP_IPV4, &src);
    CHECK_EQ(pkt.load(pkt.ctx, 96, 8, out), 0);
    CHECK(memcmp(out, ip + 92, 8) == 0);
    CHECK(pkt.load(pkt.ctx, 96, 9, out) != 0);
}

int
main(void)
{
    test_check_ipv4();
    test_check_options();
    test_check_ipv6();
    test_check_longest();
    test_wrap();
    return fp_test_result("test_loopback");
}
