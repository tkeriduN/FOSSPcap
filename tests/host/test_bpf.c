/*
 * Unit tests for the BPF validator and interpreter.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "bpf.h"
#include "test_util.h"

#define STMT(c, kk)         { (uint16_t)(c), 0, 0, (uint32_t)(kk) }
#define JUMP(c, kk, t, f)   { (uint16_t)(c), (uint8_t)(t), (uint8_t)(f), (uint32_t)(kk) }
#define NELEM(a)            ((uint32_t)(sizeof(a) / sizeof((a)[0])))

/* Runs a program on a flat packet. */
static uint32_t
run_flat(const fp_bpf_insn *prog, uint32_t n, const uint8_t *data, uint32_t caplen, uint32_t wirelen)
{
    fp_bpf_pkt pkt;

    memset(&pkt, 0, sizeof(pkt));
    pkt.head = data;
    pkt.head_len = caplen;
    pkt.caplen = caplen;
    pkt.wirelen = wirelen;
    return fp_bpf_run(prog, n, &pkt);
}

/* Runs a program with only the first 'split' bytes contiguous. */
static uint32_t
run_split(const fp_bpf_insn *prog, uint32_t n, const uint8_t *data, uint32_t caplen,
          uint32_t wirelen, uint32_t split, fp_flat_src *src)
{
    fp_bpf_pkt pkt;

    memset(src, 0, sizeof(*src));
    src->data = data + split;
    src->base = split;
    src->len = caplen - split;

    memset(&pkt, 0, sizeof(pkt));
    pkt.head = (split != 0) ? data : NULL;
    pkt.head_len = split;
    pkt.caplen = caplen;
    pkt.wirelen = wirelen;
    pkt.load = fp_flat_read;
    pkt.ctx = src;
    return fp_bpf_run(prog, n, &pkt);
}

/* "tcp dst port 80" for IPv4 over Ethernet. */
static const fp_bpf_insn tcp_dst_80[] = {
    STMT(FP_BPF_LD | FP_BPF_H | FP_BPF_ABS, 12),
    JUMP(FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K, 0x0800, 0, 8),
    STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_ABS, 23),
    JUMP(FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K, 6, 0, 6),
    STMT(FP_BPF_LD | FP_BPF_H | FP_BPF_ABS, 20),
    JUMP(FP_BPF_JMP | FP_BPF_JSET | FP_BPF_K, 0x1fff, 4, 0),
    STMT(FP_BPF_LDX | FP_BPF_MSH | FP_BPF_B, 14),
    STMT(FP_BPF_LD | FP_BPF_H | FP_BPF_IND, 16),
    JUMP(FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K, 80, 0, 1),
    STMT(FP_BPF_RET | FP_BPF_K, 262144),
    STMT(FP_BPF_RET | FP_BPF_K, 0),
};

/* Ethernet + IPv4 (20-byte header) + TCP, destination port as given. */
static void
make_tcp_packet(uint8_t pkt[54], uint16_t dport)
{
    memset(pkt, 0, 54);
    pkt[12] = 0x08;             /* EtherType IPv4 */
    pkt[13] = 0x00;
    pkt[14] = 0x45;             /* version 4, header length 5 words */
    pkt[23] = 6;                /* protocol TCP */
    pkt[34] = 0x30;             /* source port 12345 */
    pkt[35] = 0x39;
    pkt[36] = (uint8_t)(dport >> 8);
    pkt[37] = (uint8_t)dport;
}

static void
test_basics(void)
{
    static const fp_bpf_insn ret7[] = { STMT(FP_BPF_RET | FP_BPF_K, 7) };
    static const fp_bpf_insn ret_len[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_LEN, 0),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    static const fp_bpf_insn ldx_len[] = {
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_LEN, 0),
        STMT(FP_BPF_MISC | FP_BPF_TXA, 0),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    uint8_t data[8] = {0};
    fp_bpf_pkt pkt;

    memset(&pkt, 0, sizeof(pkt));
    pkt.head = data;
    pkt.head_len = 8;
    pkt.caplen = 8;
    pkt.wirelen = 8;

    /* No program accepts everything. */
    CHECK_EQ(fp_bpf_run(NULL, 0, &pkt), UINT32_MAX);

    CHECK_EQ(run_flat(ret7, 1, data, 8, 8), 7);

    /* "len" is the original length, not the captured length. */
    CHECK_EQ(run_flat(ret_len, 2, data, 8, 1500), 1500);
    CHECK_EQ(run_flat(ldx_len, 3, data, 8, 1500), 1500);

    /* Length limits are enforced by the interpreter too. */
    CHECK_EQ(fp_bpf_run(ret7, 0, &pkt), 0);
    CHECK_EQ(fp_bpf_run(ret7, FP_BPF_MAXINSNS + 1, &pkt), 0);
}

static void
test_tcp_filter(void)
{
    uint8_t pkt[54];
    fp_flat_src src;
    uint32_t split;

    CHECK(fp_bpf_validate(tcp_dst_80, NELEM(tcp_dst_80)));

    make_tcp_packet(pkt, 80);
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54), 262144);

    make_tcp_packet(pkt, 81);
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54), 0);

    make_tcp_packet(pkt, 80);
    pkt[23] = 17; /* UDP */
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54), 0);

    make_tcp_packet(pkt, 80);
    pkt[21] = 0x08; /* a later fragment: no TCP header to look at */
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54), 0);

    make_tcp_packet(pkt, 80);
    pkt[12] = 0x86; /* IPv6 EtherType */
    pkt[13] = 0xdd;
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54), 0);

    /* IPv4 options move the TCP header; MSH must follow. */
    {
        uint8_t big[58];

        memset(big, 0, sizeof(big));
        make_tcp_packet(big, 0);
        big[14] = 0x46; /* header length 6 words */
        big[36] = 0;
        big[37] = 0;
        big[40] = 0;    /* destination port now at 14 + 24 + 2 */
        big[41] = 80;
        CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), big, 58, 58), 262144);
    }

    /* Captured too short to hold the port: the load fails, the packet is rejected. */
    make_tcp_packet(pkt, 80);
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 37, 54), 0);
    CHECK_EQ(run_flat(tcp_dst_80, NELEM(tcp_dst_80), pkt, 38, 54), 262144);

    /* The same answer no matter where the contiguous part ends. */
    for (split = 0; split <= 54; split++) {
        make_tcp_packet(pkt, 80);
        CHECK_EQ(run_split(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54, split, &src), 262144);
        make_tcp_packet(pkt, 8080);
        CHECK_EQ(run_split(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54, split, &src), 0);
    }

    /* Everything contiguous: the callback must not be needed. */
    make_tcp_packet(pkt, 80);
    CHECK_EQ(run_split(tcp_dst_80, NELEM(tcp_dst_80), pkt, 54, 54, 54, &src), 262144);
    CHECK_EQ(src.calls, 0);
}

static void
test_loads(void)
{
    static const uint8_t data[8] = { 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08 };
    static const fp_bpf_insn ld_w4[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_ABS, 4),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    static const fp_bpf_insn ld_w5[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_ABS, 5),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    static const fp_bpf_insn ld_h6[] = {
        STMT(FP_BPF_LD | FP_BPF_H | FP_BPF_ABS, 6),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    static const fp_bpf_insn ld_b8[] = {
        STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_ABS, 8),
        STMT(FP_BPF_RET | FP_BPF_K, 1),
    };
    static const fp_bpf_insn ld_huge[] = {
        STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_ABS, 0xffffffffu),
        STMT(FP_BPF_RET | FP_BPF_K, 1),
    };
    /* X + k wraps around 32 bits; it must not alias a valid offset. */
    static const fp_bpf_insn ind_wrap[] = {
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM, 0xffffffffu),
        STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_IND, 2),
        STMT(FP_BPF_RET | FP_BPF_K, 1),
    };
    static const fp_bpf_insn ind_ok[] = {
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM, 3),
        STMT(FP_BPF_LD | FP_BPF_H | FP_BPF_IND, 2),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    fp_flat_src src;
    fp_bpf_pkt pkt;

    CHECK_EQ(run_flat(ld_w4, 2, data, 8, 8), 0x05060708u);
    CHECK_EQ(run_flat(ld_w5, 2, data, 8, 8), 0);          /* one byte short */
    CHECK_EQ(run_flat(ld_h6, 2, data, 8, 8), 0x0708);
    CHECK_EQ(run_flat(ld_b8, 2, data, 8, 8), 0);          /* first byte past the end */
    CHECK_EQ(run_flat(ld_huge, 2, data, 8, 8), 0);
    CHECK_EQ(run_flat(ind_wrap, 3, data, 8, 8), 0);
    CHECK_EQ(run_flat(ind_ok, 3, data, 8, 8), 0x0607);
    CHECK_EQ(run_flat(ld_w4, 2, data, 0, 8), 0);          /* nothing captured */

    /* A value that straddles the contiguous part and the callback. */
    CHECK_EQ(run_split(ld_w4, 2, data, 8, 8, 6, &src), 0x05060708u);
    CHECK_EQ(src.calls, 1);

    /*
     * Loads that end exactly at, or one byte past, the end of the packet, for
     * every position of the split. The reader counts any request outside the
     * packet as a failure (see fp_flat_violations).
     */
    {
        static const fp_bpf_insn ld_h7[] = {
            STMT(FP_BPF_LD | FP_BPF_H | FP_BPF_ABS, 7),
            STMT(FP_BPF_RET | FP_BPF_K, 1),
        };
        static const fp_bpf_insn ld_b7[] = {
            STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_ABS, 7),
            STMT(FP_BPF_RET | FP_BPF_A, 0),
        };
        static const fp_bpf_insn msh8[] = {
            STMT(FP_BPF_LDX | FP_BPF_MSH | FP_BPF_B, 8),
            STMT(FP_BPF_RET | FP_BPF_K, 1),
        };
        static const fp_bpf_insn ind_w5[] = {
            STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM, 2),
            STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_IND, 3),
            STMT(FP_BPF_RET | FP_BPF_K, 1),
        };
        uint32_t split;

        for (split = 0; split <= 8; split++) {
            CHECK_EQ(run_split(ld_w4, 2, data, 8, 8, split, &src), 0x05060708u);
            CHECK_EQ(run_split(ld_h6, 2, data, 8, 8, split, &src), 0x0708);
            CHECK_EQ(run_split(ld_b7, 2, data, 8, 8, split, &src), 0x08);
            CHECK_EQ(run_split(ld_w5, 2, data, 8, 8, split, &src), 0);
            CHECK_EQ(run_split(ld_h7, 2, data, 8, 8, split, &src), 0);
            CHECK_EQ(run_split(ld_b8, 2, data, 8, 8, split, &src), 0);
            CHECK_EQ(run_split(msh8, 2, data, 8, 8, split, &src), 0);
            CHECK_EQ(run_split(ind_w5, 3, data, 8, 8, split, &src), 0);
        }
    }

    /* A failing callback rejects the packet. */
    memset(&src, 0, sizeof(src));
    src.fail = 1;
    memset(&pkt, 0, sizeof(pkt));
    pkt.caplen = 8;
    pkt.wirelen = 8;
    pkt.load = fp_flat_read;
    pkt.ctx = &src;
    CHECK_EQ(fp_bpf_run(ld_w4, 2, &pkt), 0);

    /* Data beyond the contiguous part but no callback at all. */
    memset(&pkt, 0, sizeof(pkt));
    pkt.head = data;
    pkt.head_len = 4;
    pkt.caplen = 8;
    pkt.wirelen = 8;
    CHECK_EQ(fp_bpf_run(ld_w4, 2, &pkt), 0);

    /* head_len larger than caplen must not widen what can be read. */
    memset(&pkt, 0, sizeof(pkt));
    pkt.head = data;
    pkt.head_len = 8;
    pkt.caplen = 6;
    pkt.wirelen = 8;
    CHECK_EQ(fp_bpf_run(ld_w4, 2, &pkt), 0);
}

/* Returns A after "A = a; X = x; A = A op X". */
static uint32_t
alu_x(uint16_t op, uint32_t a, uint32_t x)
{
    fp_bpf_insn prog[4] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_IMM, 0),
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM, 0),
        STMT(0, 0),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    uint8_t data[1] = {0};

    prog[0].k = a;
    prog[1].k = x;
    prog[2].code = (uint16_t)(FP_BPF_ALU | op | FP_BPF_X);
    return run_flat(prog, 4, data, 1, 1);
}

/* Returns A after "A = a; A = A op k". */
static uint32_t
alu_k(uint16_t op, uint32_t a, uint32_t k)
{
    fp_bpf_insn prog[3] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_IMM, 0),
        STMT(0, 0),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    uint8_t data[1] = {0};

    prog[0].k = a;
    prog[1].code = (uint16_t)(FP_BPF_ALU | op | FP_BPF_K);
    prog[1].k = k;
    return run_flat(prog, 3, data, 1, 1);
}

static void
test_alu(void)
{
    static const fp_bpf_insn neg[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_IMM, 1),
        STMT(FP_BPF_ALU | FP_BPF_NEG, 0),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    uint8_t data[1] = {0};

    CHECK_EQ(alu_k(FP_BPF_ADD, 0xffffffffu, 2), 1);
    CHECK_EQ(alu_k(FP_BPF_SUB, 1, 2), 0xffffffffu);
    CHECK_EQ(alu_k(FP_BPF_MUL, 0x10000, 0x10000), 0);
    CHECK_EQ(alu_k(FP_BPF_DIV, 100, 7), 14);
    CHECK_EQ(alu_k(FP_BPF_MOD, 100, 7), 2);
    CHECK_EQ(alu_k(FP_BPF_AND, 0xf0f0, 0xff00), 0xf000);
    CHECK_EQ(alu_k(FP_BPF_OR, 0xf0f0, 0x0f00), 0xfff0);
    CHECK_EQ(alu_k(FP_BPF_XOR, 0xff, 0x0f), 0xf0);
    CHECK_EQ(alu_k(FP_BPF_LSH, 1, 31), 0x80000000u);
    CHECK_EQ(alu_k(FP_BPF_RSH, 0x80000000u, 31), 1);

    CHECK_EQ(alu_x(FP_BPF_ADD, 5, 6), 11);
    CHECK_EQ(alu_x(FP_BPF_SUB, 5, 6), 0xffffffffu);
    CHECK_EQ(alu_x(FP_BPF_MUL, 5, 6), 30);
    CHECK_EQ(alu_x(FP_BPF_DIV, 30, 6), 5);
    CHECK_EQ(alu_x(FP_BPF_MOD, 31, 6), 1);
    CHECK_EQ(alu_x(FP_BPF_AND, 6, 3), 2);
    CHECK_EQ(alu_x(FP_BPF_OR, 6, 3), 7);
    CHECK_EQ(alu_x(FP_BPF_XOR, 6, 3), 5);
    CHECK_EQ(alu_x(FP_BPF_LSH, 1, 4), 16);
    CHECK_EQ(alu_x(FP_BPF_RSH, 16, 4), 1);

    /* Division by a zero register rejects the packet instead of faulting. */
    CHECK_EQ(alu_x(FP_BPF_DIV, 30, 0), 0);
    CHECK_EQ(alu_x(FP_BPF_MOD, 30, 0), 0);

    /* Shift counts of 32 or more give 0 rather than undefined behaviour. */
    CHECK_EQ(alu_x(FP_BPF_LSH, 1, 32), 0);
    CHECK_EQ(alu_x(FP_BPF_RSH, 0xffffffffu, 32), 0);
    CHECK_EQ(alu_x(FP_BPF_LSH, 1, 0xffffffffu), 0);

    CHECK_EQ(run_flat(neg, 3, data, 1, 1), 0xffffffffu);
}

static void
test_memory_and_jumps(void)
{
    static const fp_bpf_insn store_load[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_IMM, 0x1234),
        STMT(FP_BPF_ST, 15),
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM, 0x5678),
        STMT(FP_BPF_STX, 0),
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_MEM, 0),
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_MEM, 15),
        STMT(FP_BPF_ALU | FP_BPF_ADD | FP_BPF_X, 0),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    /* Scratch memory starts at zero: no stale kernel stack can be observed. */
    static const fp_bpf_insn fresh_mem[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_MEM, 7),
        STMT(FP_BPF_ALU | FP_BPF_ADD | FP_BPF_K, 1),
        STMT(FP_BPF_RET | FP_BPF_A, 0),
    };
    static const fp_bpf_insn ja[] = {
        STMT(FP_BPF_JMP | FP_BPF_JA, 1),
        STMT(FP_BPF_RET | FP_BPF_K, 1),
        STMT(FP_BPF_RET | FP_BPF_K, 2),
    };
    static const fp_bpf_insn cmp_x[] = {
        STMT(FP_BPF_LD | FP_BPF_W | FP_BPF_IMM, 5),
        STMT(FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM, 5),
        JUMP(FP_BPF_JMP | FP_BPF_JGT | FP_BPF_X, 0, 3, 0),
        JUMP(FP_BPF_JMP | FP_BPF_JGE | FP_BPF_X, 0, 0, 2),
        JUMP(FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_X, 0, 0, 1),
        JUMP(FP_BPF_JMP | FP_BPF_JSET | FP_BPF_X, 0, 1, 0),
        STMT(FP_BPF_RET | FP_BPF_K, 0),
        STMT(FP_BPF_RET | FP_BPF_K, 9),
    };
    uint8_t data[1] = {0};

    CHECK(fp_bpf_validate(store_load, NELEM(store_load)));
    CHECK_EQ(run_flat(store_load, NELEM(store_load), data, 1, 1), 0x1234 + 0x5678);
    CHECK_EQ(run_flat(fresh_mem, 3, data, 1, 1), 1);
    CHECK_EQ(run_flat(ja, 3, data, 1, 1), 2);
    CHECK(fp_bpf_validate(cmp_x, NELEM(cmp_x)));
    CHECK_EQ(run_flat(cmp_x, NELEM(cmp_x), data, 1, 1), 9);
}

static void
test_validator(void)
{
    static const fp_bpf_insn ok[] = {
        STMT(FP_BPF_LD | FP_BPF_B | FP_BPF_ABS, 0),
        JUMP(FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K, 1, 1, 0),
        STMT(FP_BPF_RET | FP_BPF_K, 0),
        STMT(FP_BPF_RET | FP_BPF_K, 1),
    };
    static fp_bpf_insn big[FP_BPF_MAXINSNS + 1];
    fp_bpf_insn p[4];
    uint32_t i;

    CHECK(fp_bpf_validate(ok, 4));

    CHECK(!fp_bpf_validate(NULL, 1));
    CHECK(!fp_bpf_validate(ok, 0));

    /* Program size limit. */
    for (i = 0; i < NELEM(big); i++) {
        big[i].code = FP_BPF_RET | FP_BPF_K;
        big[i].jt = 0;
        big[i].jf = 0;
        big[i].k = 0;
    }
    CHECK(fp_bpf_validate(big, FP_BPF_MAXINSNS));
    CHECK(!fp_bpf_validate(big, FP_BPF_MAXINSNS + 1));

    /* The last instruction must return. */
    CHECK(!fp_bpf_validate(ok, 2));
    CHECK(!fp_bpf_validate(ok, 1));

    /* Unknown opcode. */
    memcpy(p, ok, sizeof(p));
    p[0].code = 0xffff;
    CHECK(!fp_bpf_validate(p, 4));
    p[0].code = FP_BPF_LD | FP_BPF_B | FP_BPF_MSH; /* MSH exists only for LDX */
    CHECK(!fp_bpf_validate(p, 4));

    /* Conditional jump one past the end, on either branch. */
    memcpy(p, ok, sizeof(p));
    p[1].jt = 2;
    CHECK(!fp_bpf_validate(p, 4));
    memcpy(p, ok, sizeof(p));
    p[1].jf = 2;
    CHECK(!fp_bpf_validate(p, 4));

    /* Unconditional jumps: to the last instruction is fine, beyond is not. */
    memcpy(p, ok, sizeof(p));
    p[1].code = FP_BPF_JMP | FP_BPF_JA;
    p[1].jt = 0;
    p[1].jf = 0;
    p[1].k = 1;
    CHECK(fp_bpf_validate(p, 4));
    p[1].k = 2;
    CHECK(!fp_bpf_validate(p, 4));

    /* Backward jumps, i.e. huge unsigned offsets, are rejected: no loops. */
    p[1].k = 0xffffffffu; /* -1: jump to itself */
    CHECK(!fp_bpf_validate(p, 4));
    p[1].k = 0xfffffffeu; /* -2 */
    CHECK(!fp_bpf_validate(p, 4));

    /* Scratch memory index. */
    memcpy(p, ok, sizeof(p));
    p[0].code = FP_BPF_ST;
    p[0].k = FP_BPF_MEMWORDS - 1;
    CHECK(fp_bpf_validate(p, 4));
    p[0].k = FP_BPF_MEMWORDS;
    CHECK(!fp_bpf_validate(p, 4));
    p[0].code = FP_BPF_LDX | FP_BPF_W | FP_BPF_MEM;
    CHECK(!fp_bpf_validate(p, 4));

    /* Constant division or modulo by zero. */
    memcpy(p, ok, sizeof(p));
    p[0].code = FP_BPF_ALU | FP_BPF_DIV | FP_BPF_K;
    p[0].k = 0;
    CHECK(!fp_bpf_validate(p, 4));
    p[0].code = FP_BPF_ALU | FP_BPF_MOD | FP_BPF_K;
    CHECK(!fp_bpf_validate(p, 4));
    p[0].k = 1;
    CHECK(fp_bpf_validate(p, 4));

    /* Constant shift count. */
    p[0].code = FP_BPF_ALU | FP_BPF_LSH | FP_BPF_K;
    p[0].k = 31;
    CHECK(fp_bpf_validate(p, 4));
    p[0].k = 32;
    CHECK(!fp_bpf_validate(p, 4));
}

/*
 * The interpreter must stay within bounds and terminate for any input, even a
 * program that the validator would reject. Run under AddressSanitizer this
 * catches out-of-bounds access; a hang would show up as a test timeout.
 */
static void
test_unvalidated_garbage(void)
{
    static const uint16_t classes[] = {
        FP_BPF_LD, FP_BPF_LDX, FP_BPF_ST, FP_BPF_STX, FP_BPF_ALU, FP_BPF_JMP, FP_BPF_RET, FP_BPF_MISC,
    };
    fp_bpf_insn prog[64];
    uint8_t data[64];
    fp_flat_src src;
    unsigned iter, accepted = 0;
    uint32_t i, n, caplen, split;

    fp_rng_seed(0x5eed0001);
    for (iter = 0; iter < 200000; iter++) {
        n = 1 + fp_rnd_below(NELEM(prog));
        for (i = 0; i < n; i++) {
            /* Bias towards real opcodes so that execution gets somewhere. */
            if (fp_rnd_below(8) == 0)
                prog[i].code = (uint16_t)fp_rnd();
            else
                prog[i].code = (uint16_t)(classes[fp_rnd_below(NELEM(classes))] | (fp_rnd() & 0xf8));
            prog[i].jt = (uint8_t)fp_rnd();
            prog[i].jf = (uint8_t)fp_rnd();
            prog[i].k = (fp_rnd_below(4) == 0) ? fp_rnd() : fp_rnd_below(80);
        }
        caplen = fp_rnd_below(sizeof(data) + 1);
        for (i = 0; i < caplen; i++)
            data[i] = (uint8_t)fp_rnd();
        split = fp_rnd_below(caplen + 1);

        (void)run_flat(prog, n, data, caplen, caplen + fp_rnd_below(100));
        (void)run_split(prog, n, data, caplen, caplen, split, &src);
        accepted += (unsigned)fp_bpf_validate(prog, n);
    }
    /* Not a correctness check, just evidence that the loop did something. */
    printf("  garbage programs: %u of 200000 happened to be valid\n", accepted);
}

int
main(void)
{
    test_basics();
    test_tcp_filter();
    test_loads();
    test_alu();
    test_memory_and_jumps();
    test_validator();
    test_unvalidated_garbage();
    return fp_test_result("test_bpf");
}
