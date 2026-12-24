/*
 * Classic BPF validator. See bpf.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "bpf.h"

/* Is this a known opcode with an operand that is valid on its own? */
static int
fp_bpf_valid_insn(const fp_bpf_insn *in)
{
    switch (in->code) {

    case FP_BPF_RET | FP_BPF_K:
    case FP_BPF_RET | FP_BPF_A:
    case FP_BPF_LD | FP_BPF_W | FP_BPF_ABS:
    case FP_BPF_LD | FP_BPF_H | FP_BPF_ABS:
    case FP_BPF_LD | FP_BPF_B | FP_BPF_ABS:
    case FP_BPF_LD | FP_BPF_W | FP_BPF_LEN:
    case FP_BPF_LDX | FP_BPF_W | FP_BPF_LEN:
    case FP_BPF_LD | FP_BPF_W | FP_BPF_IND:
    case FP_BPF_LD | FP_BPF_H | FP_BPF_IND:
    case FP_BPF_LD | FP_BPF_B | FP_BPF_IND:
    case FP_BPF_LDX | FP_BPF_MSH | FP_BPF_B:
    case FP_BPF_LD | FP_BPF_W | FP_BPF_IMM:
    case FP_BPF_LDX | FP_BPF_W | FP_BPF_IMM:
        return 1;

    case FP_BPF_LD | FP_BPF_W | FP_BPF_MEM:
    case FP_BPF_LDX | FP_BPF_W | FP_BPF_MEM:
    case FP_BPF_ST:
    case FP_BPF_STX:
        return in->k < FP_BPF_MEMWORDS;

    case FP_BPF_JMP | FP_BPF_JA:
    case FP_BPF_JMP | FP_BPF_JGT | FP_BPF_K:
    case FP_BPF_JMP | FP_BPF_JGE | FP_BPF_K:
    case FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_K:
    case FP_BPF_JMP | FP_BPF_JSET | FP_BPF_K:
    case FP_BPF_JMP | FP_BPF_JGT | FP_BPF_X:
    case FP_BPF_JMP | FP_BPF_JGE | FP_BPF_X:
    case FP_BPF_JMP | FP_BPF_JEQ | FP_BPF_X:
    case FP_BPF_JMP | FP_BPF_JSET | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_ADD | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_SUB | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_MUL | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_DIV | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_MOD | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_AND | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_OR | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_XOR | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_LSH | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_RSH | FP_BPF_X:
    case FP_BPF_ALU | FP_BPF_ADD | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_SUB | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_MUL | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_AND | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_OR | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_XOR | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_NEG:
    case FP_BPF_MISC | FP_BPF_TAX:
    case FP_BPF_MISC | FP_BPF_TXA:
        return 1;

    case FP_BPF_ALU | FP_BPF_DIV | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_MOD | FP_BPF_K:
        /* A constant division by zero can never succeed. */
        return in->k != 0;

    case FP_BPF_ALU | FP_BPF_LSH | FP_BPF_K:
    case FP_BPF_ALU | FP_BPF_RSH | FP_BPF_K:
        return in->k < 32;
    }
    return 0;
}

int
fp_bpf_validate(const fp_bpf_insn *prog, uint32_t len)
{
    uint32_t i, remaining;

    if (prog == NULL || len == 0 || len > FP_BPF_MAXINSNS)
        return 0;

    for (i = 0; i < len; i++) {
        const fp_bpf_insn *in = &prog[i];

        if (!fp_bpf_valid_insn(in))
            return 0;

        if (FP_BPF_CLASS(in->code) != FP_BPF_JMP)
            continue;

        /*
         * Number of instructions after this one. A jump offset is relative to
         * the next instruction, so it must be smaller than this to land inside
         * the program. Offsets are unsigned and jumps therefore forward-only,
         * which is what guarantees termination.
         */
        remaining = len - i - 1;
        if (FP_BPF_OP(in->code) == FP_BPF_JA) {
            if (in->k >= remaining)
                return 0;
        } else {
            if (in->jt >= remaining || in->jf >= remaining)
                return 0;
        }
    }

    /* Execution cannot fall off the end: the last instruction returns. */
    return FP_BPF_CLASS(prog[len - 1].code) == FP_BPF_RET;
}
