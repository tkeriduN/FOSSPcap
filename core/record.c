/*
 * Capture record format. See record.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "record.h"

void
fp_rec_hdr_init(fp_rec_hdr *hdr, int32_t tv_sec, int32_t tv_usec,
                uint32_t caplen, uint32_t datalen)
{
    hdr->tv_sec = tv_sec;
    hdr->tv_usec = tv_usec;
    hdr->caplen = caplen;
    hdr->datalen = datalen;
    hdr->hdrlen = (uint16_t)FP_REC_HDRLEN;
    hdr->pad = 0;
}

uint32_t
fp_rec_size(uint32_t caplen)
{
    if (caplen > FP_REC_MAX_CAPLEN)
        return 0;
    return (FP_REC_HDRLEN + caplen + (FP_REC_ALIGN - 1)) & ~(FP_REC_ALIGN - 1);
}
