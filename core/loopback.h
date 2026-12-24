/*
 * Packets inside the computer.
 *
 * They have no link-layer header. A capture shows them as link type DLT_NULL:
 * four bytes in host byte order that say whether an IPv4 or an IPv6 packet
 * follows. The same format is used for sending.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_LOOPBACK_H
#define FOSSPCAP_CORE_LOOPBACK_H

#include "bpf.h"

#define FP_LOOP_HDRLEN 4u

/*
 * The four bytes. AF_INET6 differs between systems; 24 is one of the values
 * that libpcap's filters and Wireshark recognise. The one Windows uses is not.
 */
#define FP_LOOP_IPV4 2u
#define FP_LOOP_IPV6 24u

/* The longest packet that can be sent, with an IPv6 header and ours. */
#define FP_LOOP_MAX_FRAME (FP_LOOP_HDRLEN + 40u + 0xffffu)

/* What usually is all that a filter looks at. */
#define FP_LOOP_HEAD 96u

/* Keeps what a packet with a family in front of it refers to. */
typedef struct fp_loop_src {
    fp_bpf_pkt ip;
    uint8_t    head[FP_LOOP_HEAD];
} fp_loop_src;

/*
 * Turns an IP packet into one that starts with the family. 'src' and what the
 * packet pointed to must stay in place for as long as the result is used.
 */
void fp_loop_wrap(fp_bpf_pkt *pkt, uint32_t family, fp_loop_src *src);

/* Where a packet that is to be sent goes. */
typedef struct fp_loop_dest {
    uint32_t family;
    uint8_t  address[16]; /* the first 4 bytes for IPv4 */
    int      loopback;    /* 127.0.0.0/8 or ::1, i.e. certain to stay in the computer */
} fp_loop_dest;

/*
 * Checks a packet that is to be sent: the family must agree with the IP
 * header, and the lengths in that header with the length of the packet. It must
 * not bring a route of its own (the IPv4 options LSRR and SSRR). The
 * checksums and everything after the IP header are the sender's business.
 * Returns 1 if the packet is acceptable, 0 otherwise.
 */
int fp_loop_check(const uint8_t *data, uint32_t len, fp_loop_dest *dest);

#endif /* FOSSPCAP_CORE_LOOPBACK_H */
