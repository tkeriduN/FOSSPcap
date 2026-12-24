/*
 * Fuzz target for the FOSSPcap core.
 *
 * Input layout: byte 0 is the number of BPF instructions (8 bytes each),
 * byte 1 selects where the packet is split, the instructions follow and the
 * rest is the packet. The program is run whether or not it validates, because
 * the interpreter must be safe either way; accepted packets are then pushed
 * through a small ring buffer and read back.
 *
 * Built with clang and -fsanitize=fuzzer this is a libFuzzer target. Built
 * with FP_FUZZ_STANDALONE it gets a main() that feeds it pseudo-random inputs,
 * which serves as a smoke test where libFuzzer is not available.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <stdlib.h>

#include "bpf.h"
#include "ring.h"

typedef struct fuzz_src {
    const uint8_t *data;
    uint32_t len;
} fuzz_src;

static int
fuzz_read(void *ctx, uint32_t off, uint32_t len, uint8_t *dst)
{
    const fuzz_src *s = (const fuzz_src *)ctx;

    /* A buggy caller must be caught here, not by reading out of bounds. */
    if (off > s->len || len > s->len - off)
        abort();
    memcpy(dst, s->data + off, len);
    return 0;
}

int
LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    fp_bpf_insn prog[64];
    uint8_t ring_mem[301], out[512];
    uint32_t ninsn, split, caplen, snap, got;
    const uint8_t *packet;
    fp_bpf_pkt pkt;
    fp_rec_hdr hdr;
    fuzz_src src;
    fp_ring ring;
    int valid;

    if (size < 2)
        return 0;
    ninsn = data[0] % (sizeof(prog) / sizeof(prog[0]) + 1);
    if (size - 2 < (size_t)ninsn * sizeof(fp_bpf_insn))
        return 0;
    memcpy(prog, data + 2, (size_t)ninsn * sizeof(fp_bpf_insn));

    packet = data + 2 + (size_t)ninsn * sizeof(fp_bpf_insn);
    size -= 2 + (size_t)ninsn * sizeof(fp_bpf_insn);
    caplen = (size > 200) ? 200 : (uint32_t)size;
    split = data[1] % (caplen + 1);

    src.data = packet;
    src.len = caplen;

    memset(&pkt, 0, sizeof(pkt));
    pkt.head = (split != 0) ? packet : NULL;
    pkt.head_len = split;
    pkt.caplen = caplen;
    pkt.wirelen = caplen + data[1];
    pkt.load = fuzz_read;
    pkt.ctx = &src;

    valid = fp_bpf_validate(prog, ninsn);
    snap = fp_bpf_run(prog, ninsn, &pkt);

    /* The split point must not change the result. */
    pkt.head = packet;
    pkt.head_len = caplen;
    pkt.load = NULL;
    if (fp_bpf_run(prog, ninsn, &pkt) != snap)
        abort();

    if (!valid || snap == 0)
        return 0;
    if (snap > caplen)
        snap = caplen;

    fp_ring_init(&ring, ring_mem, sizeof(ring_mem));
    fp_rec_hdr_init(&hdr, 0, 0, snap, pkt.wirelen);
    for (;;) {
        if (fp_ring_put(&ring, &hdr, fuzz_read, &src) != FP_RING_OK)
            break;
    }
    do {
        got = fp_ring_get(&ring, out, sizeof(out), UINT32_MAX);
        if (got % FP_REC_ALIGN != 0)
            abort();
    } while (got != 0);
    if (fp_ring_used(&ring) != 0)
        abort();
    return 0;
}

#ifdef FP_FUZZ_STANDALONE
#include <stdio.h>

int
main(void)
{
    static uint8_t buf[2 + 64 * 8 + 256];
    uint64_t state = 0x243f6a8885a308d3ull;
    unsigned iter;
    size_t size, i;

    for (iter = 0; iter < 300000; iter++) {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        size = (size_t)((state * 0x2545f4914f6cdd1dull) >> 40) % (sizeof(buf) + 1);
        for (i = 0; i < size; i++) {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            buf[i] = (uint8_t)((state * 0x2545f4914f6cdd1dull) >> 56);
        }
        /*
         * Keep most opcodes meaningful and most operands small, so that
         * programs get past the first step and loads land near the packet.
         */
        for (i = 2; i + 8 <= size; i += 8) {
            if ((buf[i + 1] & 3) != 0)
                buf[i + 1] = 0;
            if ((buf[i + 7] & 3) != 0) {
                buf[i + 5] = 0;
                buf[i + 6] = 0;
                buf[i + 7] = 0;
            }
        }
        (void)LLVMFuzzerTestOneInput(buf, size);
    }
    printf("fuzz_core smoke: ok\n");
    return 0;
}
#endif
