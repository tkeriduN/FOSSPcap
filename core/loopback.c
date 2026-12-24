/*
 * Packets inside the computer. See loopback.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "loopback.h"

/* fp_read_fn for what does not fit in 'head'. */
static int
fp_loop_load(void *ctx, uint32_t off, uint32_t len, uint8_t *dst)
{
    const fp_loop_src *src = (const fp_loop_src *)ctx;
    uint32_t n;

    if (off < FP_LOOP_HDRLEN)
        return -1;
    off -= FP_LOOP_HDRLEN;
    if (off < src->ip.head_len) {
        n = src->ip.head_len - off;
        if (n > len)
            n = len;
        memcpy(dst, src->ip.head + off, n);
        off += n;
        dst += n;
        len -= n;
    }
    if (len == 0)
        return 0;
    if (src->ip.load == NULL)
        return -1;
    return src->ip.load(src->ip.ctx, off, len, dst);
}

void
fp_loop_wrap(fp_bpf_pkt *pkt, uint32_t family, fp_loop_src *src)
{
    uint32_t n = pkt->head_len;

    if (n > FP_LOOP_HEAD - FP_LOOP_HDRLEN)
        n = FP_LOOP_HEAD - FP_LOOP_HDRLEN;
    src->ip = *pkt;
    memcpy(src->head, &family, FP_LOOP_HDRLEN);
    if (n != 0)
        memcpy(src->head + FP_LOOP_HDRLEN, pkt->head, n);

    pkt->head = src->head;
    pkt->head_len = FP_LOOP_HDRLEN + n;
    /* No packet is this long, but a wrong length must not wrap around. */
    if (pkt->caplen > UINT32_MAX - FP_LOOP_HDRLEN)
        pkt->caplen = UINT32_MAX - FP_LOOP_HDRLEN;
    if (pkt->wirelen > UINT32_MAX - FP_LOOP_HDRLEN)
        pkt->wirelen = UINT32_MAX - FP_LOOP_HDRLEN;
    pkt->caplen += FP_LOOP_HDRLEN;
    pkt->wirelen += FP_LOOP_HDRLEN;
    pkt->load = fp_loop_load;
    pkt->ctx = src;
}

static uint32_t
fp_loop_get16(const uint8_t *p)
{
    return ((uint32_t)p[0] << 8) | p[1];
}

/*
 * Whether the options of an IPv4 header leave the route to the network. A
 * source route could take the packet out of the computer. So could options that
 * somebody else reads differently, so they have to be well-formed.
 */
static int
fp_loop_options_ok(const uint8_t *ip, uint32_t hdrlen)
{
    uint32_t i = 20;

    while (i < hdrlen && ip[i] != 0) {
        if (ip[i] == 1) {
            i++;
            continue;
        }
        if (ip[i] == 131 || ip[i] == 137)
            return 0;
        if (hdrlen - i < 2 || ip[i + 1] < 2 || ip[i + 1] > hdrlen - i)
            return 0;
        i += ip[i + 1];
    }
    return 1;
}

int
fp_loop_check(const uint8_t *data, uint32_t len, fp_loop_dest *dest)
{
    static const uint8_t one[16] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const uint8_t *ip = data + FP_LOOP_HDRLEN;
    uint32_t hdrlen;

    memset(dest, 0, sizeof(*dest));
    if (len < FP_LOOP_HDRLEN)
        return 0;
    memcpy(&dest->family, data, FP_LOOP_HDRLEN);
    len -= FP_LOOP_HDRLEN;

    switch (dest->family) {
    case FP_LOOP_IPV4:
        if (len < 20 || ip[0] >> 4 != 4)
            return 0;
        hdrlen = (ip[0] & 15u) * 4;
        if (hdrlen < 20 || hdrlen > len || fp_loop_get16(ip + 2) != len ||
            !fp_loop_options_ok(ip, hdrlen))
            return 0;
        memcpy(dest->address, ip + 16, 4);
        dest->loopback = dest->address[0] == 127;
        return 1;

    case FP_LOOP_IPV6:
        if (len < 40 || ip[0] >> 4 != 6 || fp_loop_get16(ip + 4) != len - 40)
            return 0;
        memcpy(dest->address, ip + 24, 16);
        dest->loopback = memcmp(dest->address, one, 16) == 0;
        return 1;

    default:
        return 0;
    }
}
