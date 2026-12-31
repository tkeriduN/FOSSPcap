/*
 * Minimal helpers for the host tests: check macros, a deterministic random
 * number generator and a flat-buffer packet reader.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FP_TEST_UTIL_H
#define FP_TEST_UTIL_H

#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fp_test_failures;

#define CHECK(cond) \
    do { \
        if (!(cond)) { \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
            fp_test_failures++; \
        } \
    } while (0)

#define CHECK_EQ(a, b) \
    do { \
        unsigned long long fp_a_ = (unsigned long long)(a); \
        unsigned long long fp_b_ = (unsigned long long)(b); \
        if (fp_a_ != fp_b_) { \
            fprintf(stderr, "%s:%d: CHECK_EQ failed: %s = %llu, %s = %llu\n", \
                    __FILE__, __LINE__, #a, fp_a_, #b, fp_b_); \
            fp_test_failures++; \
        } \
    } while (0)

/*
 * Number of times fp_flat_read() was asked for bytes outside the packet. The
 * core promises never to do that: a kernel packet reader may rely on it.
 */
static unsigned fp_flat_violations;

static inline int
fp_test_result(const char *name)
{
    if (fp_flat_violations != 0) {
        fprintf(stderr, "%s: %u read(s) outside the packet were requested\n", name, fp_flat_violations);
        fp_test_failures++;
    }
    if (fp_test_failures != 0) {
        fprintf(stderr, "%s: %d check(s) FAILED\n", name, fp_test_failures);
        return 1;
    }
    printf("%s: ok\n", name);
    return 0;
}

/* xorshift64*: deterministic, so a failure can be reproduced from its seed. */
static uint64_t fp_rng_state = 0x9e3779b97f4a7c15ull;

static inline void
fp_rng_seed(uint64_t seed)
{
    fp_rng_state = seed ? seed : 0x9e3779b97f4a7c15ull;
}

static inline uint32_t
fp_rnd(void)
{
    fp_rng_state ^= fp_rng_state >> 12;
    fp_rng_state ^= fp_rng_state << 25;
    fp_rng_state ^= fp_rng_state >> 27;
    return (uint32_t)((fp_rng_state * 0x2545f4914f6cdd1dull) >> 32);
}

/* Uniform-ish value in [0, n); n must be nonzero. */
static inline uint32_t
fp_rnd_below(uint32_t n)
{
    return fp_rnd() % n;
}

/*
 * fp_read_fn over a flat buffer. 'base' is the packet offset that data[0]
 * corresponds to, which lets a test serve only the tail of a packet.
 */
typedef struct fp_flat_src {
    const uint8_t *data;
    uint32_t base;
    uint32_t len;
    unsigned calls;
    int fail;
} fp_flat_src;

static inline int
fp_flat_read(void *ctx, uint32_t off, uint32_t len, uint8_t *dst)
{
    fp_flat_src *s = (fp_flat_src *)ctx;

    s->calls++;
    if (s->fail)
        return -1;
    if (off < s->base || off - s->base > s->len || len > s->len - (off - s->base)) {
        fp_flat_violations++;
        return -1;
    }
    memcpy(dst, s->data + (off - s->base), len);
    return 0;
}

#endif /* FP_TEST_UTIL_H */
