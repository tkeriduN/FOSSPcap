/*
 * Validation of device-control requests.
 *
 * All lengths and simple values that come from user mode are checked here, in
 * code that can be tested and fuzzed outside the kernel. What the driver still
 * has to check itself is anything that depends on kernel state: event handles,
 * adapter GUIDs and, with fp_bpf_validate(), the filter program.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_REQUEST_H
#define FOSSPCAP_CORE_REQUEST_H

#include "bpf.h"
#include "fosspcap/ioctl.h"

typedef enum fp_req_result {
    FP_REQ_OK = 0,
    FP_REQ_UNKNOWN,    /* no such control code */
    FP_REQ_BAD_LENGTH, /* input has the wrong size */
    FP_REQ_BAD_VALUE,  /* a value is out of range */
    FP_REQ_OUT_SMALL   /* output buffer is too small */
} fp_req_result;

/* The decoded input of a request; which member is set depends on the code. */
typedef struct fp_request {
    fp_bind_req bind;       /* FP_IOCTL_BIND */
    uint32_t    value;      /* FP_IOCTL_SET_BUFFER, _SET_MIN_TO_COPY, _SET_LOOPBACK, _SET_PROMISCUOUS */
    uint64_t    event;      /* FP_IOCTL_SET_EVENT */
    uint32_t    insn_count; /* FP_IOCTL_SET_BPF; 0 removes the filter */
    uint32_t    list_max;   /* FP_IOCTL_LIST_ADAPTERS: entries that fit */
} fp_request;

/*
 * Checks a request. 'in' has 'in_len' bytes and may be NULL if that is 0;
 * 'out_len' is the size of the output buffer. No alignment is assumed.
 */
fp_req_result fp_request_parse(uint32_t code, const void *in, uint32_t in_len,
                               uint32_t out_len, fp_request *req);

#endif /* FOSSPCAP_CORE_REQUEST_H */
