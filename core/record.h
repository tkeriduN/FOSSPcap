/*
 * Layout of captured packets in a capture buffer.
 *
 * A buffer handed to user mode is a sequence of records. Each record is a
 * header followed by the captured bytes, padded with zeros to a 4-byte
 * boundary. This is the format WinPcap defined (struct bpf_hdr in Packet32.h)
 * and the one libpcap's pcap-npf.c parses, so it is a fixed interface.
 *
 * The time stamp has 32-bit seconds because that is what the format has; it
 * runs out in 2038.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_RECORD_H
#define FOSSPCAP_CORE_RECORD_H

#include "fp_port.h"

typedef struct fp_rec_hdr {
    int32_t  tv_sec;   /* seconds since 1970-01-01 UTC */
    int32_t  tv_usec;  /* microseconds, or nanoseconds in nanosecond mode */
    uint32_t caplen;   /* bytes of packet data that follow */
    uint32_t datalen;  /* original length of the packet */
    uint16_t hdrlen;   /* FP_REC_HDRLEN */
    uint16_t pad;      /* always zero */
} fp_rec_hdr;

#define FP_REC_HDRLEN 20u
#define FP_REC_ALIGN  4u

FP_STATIC_ASSERT(sizeof(fp_rec_hdr) == FP_REC_HDRLEN, rec_hdr_size);

/* Largest caplen for which the record size still fits comfortably in 32 bits. */
#define FP_REC_MAX_CAPLEN 0x3fffffffu

/* Fills in a header; every byte of it, including padding, is defined. */
void fp_rec_hdr_init(fp_rec_hdr *hdr, int32_t tv_sec, int32_t tv_usec,
                     uint32_t caplen, uint32_t datalen);

/* Total size of a record with 'caplen' data bytes, or 0 if caplen is too large. */
uint32_t fp_rec_size(uint32_t caplen);

#endif /* FOSSPCAP_CORE_RECORD_H */
