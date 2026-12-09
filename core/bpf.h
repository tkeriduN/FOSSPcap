/*
 * Classic BPF: validator and interpreter.
 *
 * Filter programs arrive from user mode, so they are untrusted. A program must
 * pass fp_bpf_validate() before it is installed. The interpreter is written to
 * be memory-safe and to terminate even for a program that was never validated;
 * validation is what guarantees a program is meaningful.
 *
 * Compared with libpcap's user-mode interpreter this one is deliberately
 * stricter, as a kernel implementation must be:
 *   - jumps are forward only, so every program terminates. libpcap implements
 *     "protochain" with backward jumps; such filters are rejected here and
 *     libpcap then filters in user mode instead;
 *   - at most FP_BPF_MAXINSNS instructions.
 * For every program accepted here the result equals libpcap's.
 *
 * There is no JIT: generated code is incompatible with HVCI.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_BPF_H
#define FOSSPCAP_CORE_BPF_H

#include "fp_port.h"

#define FP_BPF_MEMWORDS 16
#define FP_BPF_MAXINSNS 4096u

/* Same layout as struct bpf_insn in <pcap/bpf.h> and Packet32.h. */
typedef struct fp_bpf_insn {
    uint16_t code;
    uint8_t  jt;
    uint8_t  jf;
    uint32_t k;
} fp_bpf_insn;

FP_STATIC_ASSERT(sizeof(fp_bpf_insn) == 8, bpf_insn_size);

/* Instruction classes. */
#define FP_BPF_CLASS(code) ((code) & 0x07)
#define FP_BPF_LD   0x00
#define FP_BPF_LDX  0x01
#define FP_BPF_ST   0x02
#define FP_BPF_STX  0x03
#define FP_BPF_ALU  0x04
#define FP_BPF_JMP  0x05
#define FP_BPF_RET  0x06
#define FP_BPF_MISC 0x07

/* LD/LDX: size and addressing mode. */
#define FP_BPF_W   0x00
#define FP_BPF_H   0x08
#define FP_BPF_B   0x10
#define FP_BPF_IMM 0x00
#define FP_BPF_ABS 0x20
#define FP_BPF_IND 0x40
#define FP_BPF_MEM 0x60
#define FP_BPF_LEN 0x80
#define FP_BPF_MSH 0xa0

/* ALU and JMP operations. */
#define FP_BPF_OP(code) ((code) & 0xf0)
#define FP_BPF_ADD  0x00
#define FP_BPF_SUB  0x10
#define FP_BPF_MUL  0x20
#define FP_BPF_DIV  0x30
#define FP_BPF_OR   0x40
#define FP_BPF_AND  0x50
#define FP_BPF_LSH  0x60
#define FP_BPF_RSH  0x70
#define FP_BPF_NEG  0x80
#define FP_BPF_MOD  0x90
#define FP_BPF_XOR  0xa0
#define FP_BPF_JA   0x00
#define FP_BPF_JEQ  0x10
#define FP_BPF_JGT  0x20
#define FP_BPF_JGE  0x30
#define FP_BPF_JSET 0x40

/* Operand source, RET value, MISC operations. */
#define FP_BPF_K   0x00
#define FP_BPF_X   0x08
#define FP_BPF_A   0x10
#define FP_BPF_TAX 0x00
#define FP_BPF_TXA 0x80

/*
 * A packet as the interpreter sees it.
 *
 * 'caplen' bytes are available in total. The first 'head_len' of them are
 * contiguous at 'head'; anything beyond is fetched through 'load', which may be
 * NULL if the whole packet is in 'head'. 'wirelen' is the original length of
 * the packet and is what the BPF "len" operand yields.
 */
typedef struct fp_bpf_pkt {
    const uint8_t *head;
    uint32_t       head_len;
    uint32_t       caplen;
    uint32_t       wirelen;
    fp_read_fn     load;
    void          *ctx;
} fp_bpf_pkt;

/* Returns 1 if the program may be installed, 0 otherwise. */
int fp_bpf_validate(const fp_bpf_insn *prog, uint32_t len);

/*
 * Runs a program on a packet and returns the number of bytes to capture;
 * 0 means the packet is rejected. A NULL program accepts every packet in full
 * and returns UINT32_MAX.
 */
uint32_t fp_bpf_run(const fp_bpf_insn *prog, uint32_t len, const fp_bpf_pkt *pkt);

#endif /* FOSSPCAP_CORE_BPF_H */
