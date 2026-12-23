/*
 * The packet filter of a network adapter, shared between the drivers above us
 * and captures in promiscuous mode.
 *
 * The adapter is told what the drivers above want, plus promiscuous mode while
 * a capture asks for it. What the adapter then receives in excess must not be
 * passed on to the drivers above: it is sifted out after it has been captured.
 *
 * Changes are made one at a time: fp_hwf_prepare() before the adapter is told,
 * fp_hwf_commit() when it has answered. In between, the adapter may already be
 * in either state. If there is any doubt about what the drivers above want,
 * nothing is sifted out.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_HWFILTER_H
#define FOSSPCAP_CORE_HWFILTER_H

#include "fp_port.h"

/* NDIS_PACKET_TYPE_PROMISCUOUS */
#define FP_HWF_PROMISCUOUS 0x20u

/*
 * NDIS_PACKET_TYPE_ALL_LOCAL: everything that is sent or received. Packets that
 * this computer sends to others are then looped back, and must get through.
 */
#define FP_HWF_ALL_LOCAL 0x80u

typedef struct fp_hwfilter {
    uint32_t above;      /* what the drivers above have set */
    uint32_t card;       /* what the adapter has been told */
    uint32_t next_above; /* the same two, once a change has succeeded */
    uint32_t next_card;
    uint32_t users;      /* captures in promiscuous mode */
    int      active;     /* they are heeded; not so while the driver is paused */
    int      known;      /* 'above' and 'card' are valid */
    int      sift;       /* packets for others are not to be passed on */
} fp_hwfilter;

void fp_hwf_init(fp_hwfilter *f);

/* Takes the filter that was set before we were there. Only while !f->known. */
void fp_hwf_learn(fp_hwfilter *f, uint32_t filter);

/*
 * Starts a change to the filter 'above' and the current 'users' and 'active'.
 * Returns what the adapter is to be told.
 */
uint32_t fp_hwf_prepare(fp_hwfilter *f, uint32_t above);

/* Ends a change; 'ok' says whether the adapter has accepted it. */
void fp_hwf_commit(fp_hwfilter *f, int ok);

/* Whether a frame to 'dst' is for another computer than the one with 'own'. */
int fp_hwf_is_foreign(const uint8_t dst[6], const uint8_t own[6]);

#endif /* FOSSPCAP_CORE_HWFILTER_H */
