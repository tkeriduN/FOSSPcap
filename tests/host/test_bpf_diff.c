/*
 * Differential test: FOSSPcap's BPF interpreter against libpcap's.
 *
 * libpcap compiles filter expressions into BPF programs and expects the kernel
 * to give the same answer its own interpreter would. This test generates
 * random programs and packets and requires that, for every program our
 * validator accepts:
 *   - libpcap's validator accepts it too, and
 *   - both interpreters return the same value, whether the packet is presented
 *     to ours as one flat buffer or split at a random point.
 *
 * The oracle is bpf_filter.c from the pinned libpcap submodule, called through
 * its public functions bpf_validate() and bpf_filter().
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <sys/types.h>

#include <pcap/bpf.h>

#include "bpf.h"
#include "test_util.h"

FP_STATIC_ASSERT(sizeof(struct bpf_insn) == sizeof(fp_bpf_insn), insn_same_size);
FP_STATIC_ASSERT(offsetof(struct bpf_insn, k) == offsetof(fp_bpf_insn, k), insn_same_k);

#define NELEM(a) ((uint32_t)(sizeof(a) / sizeof((a)[0])))
#define MAX_PROG 48
#define MAX_PKT  96

/* Every opcode the instruction set defines, except RET, which ends a program. */
static const uint16_t opcodes[] = {
    FP_BPF_LD | FP_BPF_W | FP_BPF_ABS, FP_BPF_LD | FP_BPF_H | FP_BPF_ABS, FP_BPF_LD | FP_BPF_B | FP_BPF_ABS,
    FP_BPF_LD | FP_BPF_W | FP_BPF_IND, FP_BPF_LD | FP_BPF_H | FP_BPF_IND, FP_BPF_LD | FP_BPF_B | FP_BPF_IND,
    FP_BPF_LD | FP_BPF_W | FP_BPF_LEN, FP_BPF_LDX | FP_BPF_W | FP_BPF_LEN,
    FP_BPF_LDX | FP_BPF_MSH | FP_BPF_B,
    FP_BPF_LD | FP_BPF_W | FP_BPF_IMM, FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM,
    FP_BPF_LD | FP_BPF_W | FP_BPF_MEM, FP_BPF_LDX | FP_BPF_W | FP_BPF_MEM,
    FP_BPF_ST, FP_BPF_STX,
    FP_BPF_JMP | FP_BPF_JA,
    FP_BPF_JMP | FP_BPF_JGT | FP_BPF_K, FP_BPF_JMP | FP_BPF_JGE | FP_BPF_K,
    FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K, FP_BPF_JMP | FP_BPF_JSET | FP_BPF_K,
    FP_BPF_JMP | FP_BPF_JGT | FP_BPF_X, FP_BPF_JMP | FP_BPF_JGE | FP_BPF_X,
    FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_X, FP_BPF_JMP | FP_BPF_JSET | FP_BPF_X,
    FP_BPF_ALU | FP_BPF_ADD | FP_BPF_X, FP_BPF_ALU | FP_BPF_SUB | FP_BPF_X, FP_BPF_ALU | FP_BPF_MUL | FP_BPF_X,
    FP_BPF_ALU | FP_BPF_DIV | FP_BPF_X, FP_BPF_ALU | FP_BPF_MOD | FP_BPF_X, FP_BPF_ALU | FP_BPF_AND | FP_BPF_X,
    FP_BPF_ALU | FP_BPF_OR | FP_BPF_X, FP_BPF_ALU | FP_BPF_XOR | FP_BPF_X, FP_BPF_ALU | FP_BPF_LSH | FP_BPF_X,
    FP_BPF_ALU | FP_BPF_RSH | FP_BPF_X,
    FP_BPF_ALU | FP_BPF_ADD | FP_BPF_K, FP_BPF_ALU | FP_BPF_SUB | FP_BPF_K, FP_BPF_ALU | FP_BPF_MUL | FP_BPF_K,
    FP_BPF_ALU | FP_BPF_DIV | FP_BPF_K, FP_BPF_ALU | FP_BPF_MOD | FP_BPF_K, FP_BPF_ALU | FP_BPF_AND | FP_BPF_K,
    FP_BPF_ALU | FP_BPF_OR | FP_BPF_K, FP_BPF_ALU | FP_BPF_XOR | FP_BPF_K, FP_BPF_ALU | FP_BPF_LSH | FP_BPF_K,
    FP_BPF_ALU | FP_BPF_RSH | FP_BPF_K,
    FP_BPF_ALU | FP_BPF_NEG,
    FP_BPF_MISC | FP_BPF_TAX, FP_BPF_MISC | FP_BPF_TXA,
};

static unsigned opcode_generated[NELEM(opcodes)];

/* A constant that is interesting in comparisons and arithmetic. */
static uint32_t
rnd_value(void)
{
    switch (fp_rnd_below(6)) {
    case 0: return 0;
    case 1: return fp_rnd_below(4);
    case 2: return fp_rnd_below(256);
    case 3: return 0x80000000u >> fp_rnd_below(32);
    case 4: return 0xffffffffu - fp_rnd_below(3);
    default: return fp_rnd();
    }
}

/* A packet offset: mostly inside or just past the packet, sometimes far out. */
static uint32_t
rnd_offset(void)
{
    switch (fp_rnd_below(8)) {
    case 0: return 0xffffffffu - fp_rnd_below(8);
    case 1: return fp_rnd();
    default: return fp_rnd_below(MAX_PKT + 8);
    }
}

/* Builds a program of n instructions that satisfies the validator's rules. */
static void
gen_valid_program(fp_bpf_insn *prog, uint32_t n)
{
    uint32_t i, remaining, limit;

    for (i = 0; i + 1 < n; i++) {
        fp_bpf_insn *in = &prog[i];

        in->code = opcodes[fp_rnd_below(NELEM(opcodes))];
        in->jt = 0;
        in->jf = 0;
        in->k = rnd_value();
        remaining = n - i - 1;

        switch (FP_BPF_CLASS(in->code)) {
        case FP_BPF_LD:
        case FP_BPF_LDX:
            if ((in->code & 0xe0) == FP_BPF_MEM)
                in->k = fp_rnd_below(FP_BPF_MEMWORDS);
            else if ((in->code & 0xe0) != FP_BPF_IMM)
                in->k = rnd_offset();
            break;
        case FP_BPF_ST:
        case FP_BPF_STX:
            in->k = fp_rnd_below(FP_BPF_MEMWORDS);
            break;
        case FP_BPF_JMP:
            if (FP_BPF_OP(in->code) == FP_BPF_JA) {
                in->k = fp_rnd_below(remaining);
            } else {
                limit = (remaining < 256) ? remaining : 256;
                in->jt = (uint8_t)fp_rnd_below(limit);
                in->jf = (uint8_t)fp_rnd_below(limit);
            }
            break;
        case FP_BPF_ALU:
            if (in->code == (FP_BPF_ALU | FP_BPF_DIV | FP_BPF_K) ||
                in->code == (FP_BPF_ALU | FP_BPF_MOD | FP_BPF_K)) {
                if (in->k == 0)
                    in->k = 1 + fp_rnd_below(9);
            } else if (in->code == (FP_BPF_ALU | FP_BPF_LSH | FP_BPF_K) ||
                       in->code == (FP_BPF_ALU | FP_BPF_RSH | FP_BPF_K)) {
                in->k = fp_rnd_below(32);
            }
            break;
        default:
            break;
        }
    }

    prog[n - 1].code = (uint16_t)(FP_BPF_RET | (fp_rnd_below(2) ? FP_BPF_A : FP_BPF_K));
    prog[n - 1].jt = 0;
    prog[n - 1].jf = 0;
    prog[n - 1].k = rnd_value();
}

/* Changes one field of one instruction to an arbitrary value. */
static void
mutate(fp_bpf_insn *prog, uint32_t n)
{
    fp_bpf_insn *in = &prog[fp_rnd_below(n)];

    switch (fp_rnd_below(4)) {
    case 0: in->code = (uint16_t)fp_rnd(); break;
    case 1: in->jt = (uint8_t)fp_rnd(); break;
    case 2: in->jf = (uint8_t)fp_rnd(); break;
    default: in->k = fp_rnd(); break;
    }
}

/* Counts how often each opcode appears in the generated programs. */
static void
note_opcodes(const fp_bpf_insn *prog, uint32_t n)
{
    uint32_t i, j;

    for (i = 0; i < n; i++)
        for (j = 0; j < NELEM(opcodes); j++)
            if (prog[i].code == opcodes[j])
                opcode_generated[j]++;
}

static void
print_case(const fp_bpf_insn *prog, uint32_t n, const uint8_t *pkt, uint32_t caplen, uint32_t wirelen)
{
    uint32_t i;

    fprintf(stderr, "  program (%u instructions):\n", n);
    for (i = 0; i < n; i++)
        fprintf(stderr, "    %2u: code=0x%04x jt=%u jf=%u k=0x%08x\n",
                i, prog[i].code, prog[i].jt, prog[i].jf, prog[i].k);
    fprintf(stderr, "  packet caplen=%u wirelen=%u:", caplen, wirelen);
    for (i = 0; i < caplen; i++)
        fprintf(stderr, " %02x", pkt[i]);
    fprintf(stderr, "\n");
}

/* Compares both interpreters on one program and several packets. */
static void
compare(const fp_bpf_insn *prog, uint32_t n, unsigned *nonzero)
{
    uint8_t pkt[MAX_PKT + 1];
    fp_flat_src src;
    fp_bpf_pkt view;
    uint32_t caplen, wirelen, split, i, ours, ours_split, theirs;
    int p;

    for (p = 0; p < 4; p++) {
        caplen = fp_rnd_below(MAX_PKT + 1);
        wirelen = caplen + (fp_rnd_below(2) ? 0 : fp_rnd_below(2000));
        for (i = 0; i < caplen; i++)
            pkt[i] = (uint8_t)fp_rnd();
        /* Small values make "MSH" and indirect loads land inside the packet. */
        if (caplen > 14 && fp_rnd_below(2))
            pkt[14] = (uint8_t)(0x40 | fp_rnd_below(16));

        memset(&view, 0, sizeof(view));
        view.head = pkt;
        view.head_len = caplen;
        view.caplen = caplen;
        view.wirelen = wirelen;
        ours = fp_bpf_run(prog, n, &view);

        split = fp_rnd_below(caplen + 1);
        memset(&src, 0, sizeof(src));
        src.data = pkt + split;
        src.base = split;
        src.len = caplen - split;
        view.head = (split != 0) ? pkt : NULL;
        view.head_len = split;
        view.load = fp_flat_read;
        view.ctx = &src;
        ours_split = fp_bpf_run(prog, n, &view);

        theirs = bpf_filter((const struct bpf_insn *)prog, pkt, wirelen, caplen);

        if (ours != theirs || ours_split != theirs) {
            fprintf(stderr, "MISMATCH: flat=%u split(at %u)=%u libpcap=%u\n", ours, split, ours_split, theirs);
            print_case(prog, n, pkt, caplen, wirelen);
            fp_test_failures++;
            return;
        }
        if (theirs != 0)
            (*nonzero)++;
    }
}

int
main(void)
{
    enum { PROGRAMS = 300000 };
    fp_bpf_insn prog[MAX_PROG];
    unsigned iter, valid = 0, mutated_valid = 0, mutated_invalid = 0, nonzero = 0;
    uint32_t n, j;

    fp_rng_seed(0xd1ff0001);

    for (iter = 0; iter < PROGRAMS && fp_test_failures == 0; iter++) {
        n = 1 + fp_rnd_below(MAX_PROG);
        gen_valid_program(prog, n);

        /* The generator's output is valid by construction, for both validators. */
        if (!fp_bpf_validate(prog, n)) {
            fprintf(stderr, "generated program rejected by fp_bpf_validate\n");
            print_case(prog, n, NULL, 0, 0);
            fp_test_failures++;
            break;
        }
        if (!bpf_validate((const struct bpf_insn *)prog, (int)n)) {
            fprintf(stderr, "generated program rejected by libpcap's bpf_validate\n");
            print_case(prog, n, NULL, 0, 0);
            fp_test_failures++;
            break;
        }
        valid++;
        note_opcodes(prog, n);
        compare(prog, n, &nonzero);

        /*
         * Mutated programs probe the validator. Whatever we accept, libpcap
         * must accept and agree on; what we reject is not compared, because
         * libpcap deliberately allows more (backward jumps).
         */
        mutate(prog, n);
        if (fp_bpf_validate(prog, n)) {
            if (!bpf_validate((const struct bpf_insn *)prog, (int)n)) {
                fprintf(stderr, "accepted by fp_bpf_validate but rejected by libpcap\n");
                print_case(prog, n, NULL, 0, 0);
                fp_test_failures++;
                break;
            }
            mutated_valid++;
            compare(prog, n, &nonzero);
        } else {
            mutated_invalid++;
        }
    }

    printf("  %u generated programs, %u mutated accepted, %u mutated rejected, %u accepting runs\n",
           valid, mutated_valid, mutated_invalid, nonzero);

    /* Guard against a generator that quietly stopped covering something. */
    for (j = 0; j < NELEM(opcodes); j++)
        CHECK(opcode_generated[j] > 0);
    CHECK(mutated_valid > 1000);
    CHECK(mutated_invalid > 1000);
    CHECK(nonzero > 1000);

    return fp_test_result("test_bpf_diff");
}
