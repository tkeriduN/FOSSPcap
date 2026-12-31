/*
 * Classic BPF interpreter. See bpf.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "bpf.h"

/*
 * Copies n bytes (1..4) at packet offset 'off' to 'out'.
 * Returns 1 on success, 0 if they lie outside the captured data.
 * 'off' is 64 bits wide so that callers can add X and k without wrapping.
 */
static int
fp_fetch(const fp_bpf_pkt *p, uint64_t off, uint32_t n, uint8_t *out)
{
    uint32_t o, head, first;

    if (off > p->caplen || n > p->caplen - off)
        return 0;
    o = (uint32_t)off;

    head = (p->head != NULL) ? p->head_len : 0;
    if (head > p->caplen)
        head = p->caplen;

    if (n <= head && o <= head - n) {
        memcpy(out, p->head + o, n);
        return 1;
    }
    if (p->load == NULL)
        return 0;
    if (o >= head)
        return p->load(p->ctx, o, n, out) == 0;

    /* The value straddles the end of the contiguous part. */
    first = head - o;
    memcpy(out, p->head + o, first);
    return p->load(p->ctx, head, n - first, out + first) == 0;
}

static uint32_t
fp_be32(const uint8_t *b)
{
    return ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
}

static uint32_t
fp_be16(const uint8_t *b)
{
    return ((uint32_t)b[0] << 8) | b[1];
}

uint32_t
fp_bpf_run(const fp_bpf_insn *prog, uint32_t len, const fp_bpf_pkt *pkt)
{
    uint32_t mem[FP_BPF_MEMWORDS] = {0};
    uint32_t A = 0, X = 0;
    uint32_t pc = 0;
    uint8_t b[4];

    if (prog == NULL)
        return UINT32_MAX;
    if (len == 0 || len > FP_BPF_MAXINSNS)
        return 0;

    for (;;) {
        const fp_bpf_insn *in;

        /*
         * Bounds are checked on every step, so even an unvalidated program
         * cannot run off the end. pc never exceeds len + 255 and therefore
         * cannot wrap.
         */
        if (pc >= len)
            return 0;
        in = &prog[pc++];

        switch (in->code) {

        default:
            return 0;

        case FP_BPF_RET | FP_BPF_K:
            return in->k;

        case FP_BPF_RET | FP_BPF_A:
            return A;

        case FP_BPF_LD | FP_BPF_W | FP_BPF_ABS:
            if (!fp_fetch(pkt, in->k, 4, b))
                return 0;
            A = fp_be32(b);
            break;

        case FP_BPF_LD | FP_BPF_H | FP_BPF_ABS:
            if (!fp_fetch(pkt, in->k, 2, b))
                return 0;
            A = fp_be16(b);
            break;

        case FP_BPF_LD | FP_BPF_B | FP_BPF_ABS:
            if (!fp_fetch(pkt, in->k, 1, b))
                return 0;
            A = b[0];
            break;

        case FP_BPF_LD | FP_BPF_W | FP_BPF_LEN:
            A = pkt->wirelen;
            break;

        case FP_BPF_LDX | FP_BPF_W | FP_BPF_LEN:
            X = pkt->wirelen;
            break;

        case FP_BPF_LD | FP_BPF_W | FP_BPF_IND:
            if (!fp_fetch(pkt, (uint64_t)X + in->k, 4, b))
                return 0;
            A = fp_be32(b);
            break;

        case FP_BPF_LD | FP_BPF_H | FP_BPF_IND:
            if (!fp_fetch(pkt, (uint64_t)X + in->k, 2, b))
                return 0;
            A = fp_be16(b);
            break;

        case FP_BPF_LD | FP_BPF_B | FP_BPF_IND:
            if (!fp_fetch(pkt, (uint64_t)X + in->k, 1, b))
                return 0;
            A = b[0];
            break;

        case FP_BPF_LDX | FP_BPF_MSH | FP_BPF_B:
            if (!fp_fetch(pkt, in->k, 1, b))
                return 0;
            X = (uint32_t)(b[0] & 0x0f) << 2;
            break;

        case FP_BPF_LD | FP_BPF_W | FP_BPF_IMM:
            A = in->k;
            break;

        case FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM:
            X = in->k;
            break;

        case FP_BPF_LD | FP_BPF_W | FP_BPF_MEM:
            if (in->k >= FP_BPF_MEMWORDS)
                return 0;
            A = mem[in->k];
            break;

        case FP_BPF_LDX | FP_BPF_W | FP_BPF_MEM:
            if (in->k >= FP_BPF_MEMWORDS)
                return 0;
            X = mem[in->k];
            break;

        case FP_BPF_ST:
            if (in->k >= FP_BPF_MEMWORDS)
                return 0;
            mem[in->k] = A;
            break;

        case FP_BPF_STX:
            if (in->k >= FP_BPF_MEMWORDS)
                return 0;
            mem[in->k] = X;
            break;

        case FP_BPF_JMP | FP_BPF_JA:
            /* Forward only; k is unsigned, so a "negative" offset is out of range. */
            if (in->k >= len - pc)
                return 0;
            pc += in->k;
            break;

        case FP_BPF_JMP | FP_BPF_JGT | FP_BPF_K:
            pc += (A > in->k) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JGE | FP_BPF_K:
            pc += (A >= in->k) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K:
            pc += (A == in->k) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JSET | FP_BPF_K:
            pc += (A & in->k) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JGT | FP_BPF_X:
            pc += (A > X) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JGE | FP_BPF_X:
            pc += (A >= X) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_X:
            pc += (A == X) ? in->jt : in->jf;
            break;

        case FP_BPF_JMP | FP_BPF_JSET | FP_BPF_X:
            pc += (A & X) ? in->jt : in->jf;
            break;

        case FP_BPF_ALU | FP_BPF_ADD | FP_BPF_X:
            A += X;
            break;

        case FP_BPF_ALU | FP_BPF_SUB | FP_BPF_X:
            A -= X;
            break;

        case FP_BPF_ALU | FP_BPF_MUL | FP_BPF_X:
            A *= X;
            break;

        case FP_BPF_ALU | FP_BPF_DIV | FP_BPF_X:
            if (X == 0)
                return 0;
            A /= X;
            break;

        case FP_BPF_ALU | FP_BPF_MOD | FP_BPF_X:
            if (X == 0)
                return 0;
            A %= X;
            break;

        case FP_BPF_ALU | FP_BPF_AND | FP_BPF_X:
            A &= X;
            break;

        case FP_BPF_ALU | FP_BPF_OR | FP_BPF_X:
            A |= X;
            break;

        case FP_BPF_ALU | FP_BPF_XOR | FP_BPF_X:
            A ^= X;
            break;

        case FP_BPF_ALU | FP_BPF_LSH | FP_BPF_X:
            /* Shifting by the width of the type or more is undefined in C. */
            A = (X < 32) ? A << X : 0;
            break;

        case FP_BPF_ALU | FP_BPF_RSH | FP_BPF_X:
            A = (X < 32) ? A >> X : 0;
            break;

        case FP_BPF_ALU | FP_BPF_ADD | FP_BPF_K:
            A += in->k;
            break;

        case FP_BPF_ALU | FP_BPF_SUB | FP_BPF_K:
            A -= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_MUL | FP_BPF_K:
            A *= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_DIV | FP_BPF_K:
            if (in->k == 0)
                return 0;
            A /= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_MOD | FP_BPF_K:
            if (in->k == 0)
                return 0;
            A %= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_AND | FP_BPF_K:
            A &= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_OR | FP_BPF_K:
            A |= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_XOR | FP_BPF_K:
            A ^= in->k;
            break;

        case FP_BPF_ALU | FP_BPF_LSH | FP_BPF_K:
            A = (in->k < 32) ? A << in->k : 0;
            break;

        case FP_BPF_ALU | FP_BPF_RSH | FP_BPF_K:
            A = (in->k < 32) ? A >> in->k : 0;
            break;

        case FP_BPF_ALU | FP_BPF_NEG:
            A = 0u - A;
            break;

        case FP_BPF_MISC | FP_BPF_TAX:
            X = A;
            break;

        case FP_BPF_MISC | FP_BPF_TXA:
            A = X;
            break;
        }
    }
}
