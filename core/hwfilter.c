/*
 * The packet filter of a network adapter. See hwfilter.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "hwfilter.h"

void
fp_hwf_init(fp_hwfilter *f)
{
    memset(f, 0, sizeof(*f));
}

/* Whether packets for others may arrive that nobody above has asked for. */
static int
excess(uint32_t card, uint32_t above)
{
    return (card & FP_HWF_PROMISCUOUS) != 0 && (above & (FP_HWF_PROMISCUOUS | FP_HWF_ALL_LOCAL)) == 0;
}

void
fp_hwf_learn(fp_hwfilter *f, uint32_t filter)
{
    f->above = filter;
    f->card = filter;
    f->known = 1;
    f->sift = 0;
}

uint32_t
fp_hwf_prepare(fp_hwfilter *f, uint32_t above)
{
    f->next_above = above;
    f->next_card = above | ((f->users != 0 && f->active) ? FP_HWF_PROMISCUOUS : 0);

    /* Sift if either state of the adapter calls for it and no driver objects. */
    f->sift = f->known && excess(f->card | f->next_card, f->above | f->next_above);
    return f->next_card;
}

void
fp_hwf_commit(fp_hwfilter *f, int ok)
{
    if (ok) {
        f->above = f->next_above;
        f->card = f->next_card;
        f->known = 1;
    }
    f->sift = f->known && excess(f->card, f->above);
}

int
fp_hwf_is_foreign(const uint8_t dst[6], const uint8_t own[6])
{
    /* The lowest bit of the first byte marks multicast and broadcast. */
    return (dst[0] & 1) == 0 && memcmp(dst, own, 6) != 0;
}
