/*
 * Validation of device-control requests. See request.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "request.h"

FP_STATIC_ASSERT(sizeof(fp_bpf_insn) == 8, request_insn_size);
FP_STATIC_ASSERT(FP_MAX_BUFFER_SIZE <= 0x40000000u, request_buffer_limit);

fp_req_result
fp_request_parse(uint32_t code, const void *in, uint32_t in_len,
                 uint32_t out_len, fp_request *req)
{
    fp_u32_req u32;
    fp_event_req event;

    memset(req, 0, sizeof(*req));

    switch (code) {
    case FP_IOCTL_GET_VERSION:
        if (in_len != 0)
            return FP_REQ_BAD_LENGTH;
        return (out_len < sizeof(fp_version_info)) ? FP_REQ_OUT_SMALL : FP_REQ_OK;

    case FP_IOCTL_LIST_ADAPTERS:
        if (in_len != 0)
            return FP_REQ_BAD_LENGTH;
        if (out_len < sizeof(fp_adapter_list))
            return FP_REQ_OUT_SMALL;
        req->list_max = (out_len - (uint32_t)sizeof(fp_adapter_list)) /
                        (uint32_t)sizeof(fp_adapter_info);
        return FP_REQ_OK;

    case FP_IOCTL_BIND:
        if (in_len != sizeof(req->bind))
            return FP_REQ_BAD_LENGTH;
        if (out_len < sizeof(fp_adapter_info))
            return FP_REQ_OUT_SMALL;
        memcpy(&req->bind, in, sizeof(req->bind));
        return FP_REQ_OK;

    case FP_IOCTL_SET_BPF:
        if (in_len % sizeof(fp_bpf_insn) != 0)
            return FP_REQ_BAD_LENGTH;
        if (in_len / sizeof(fp_bpf_insn) > FP_BPF_MAXINSNS)
            return FP_REQ_BAD_VALUE;
        req->insn_count = in_len / (uint32_t)sizeof(fp_bpf_insn);
        return FP_REQ_OK;

    case FP_IOCTL_SET_BUFFER:
    case FP_IOCTL_SET_MIN_TO_COPY:
    case FP_IOCTL_SET_LOOPBACK:
    case FP_IOCTL_SET_PROMISCUOUS:
        if (in_len != sizeof(u32))
            return FP_REQ_BAD_LENGTH;
        memcpy(&u32, in, sizeof(u32));
        if (code == FP_IOCTL_SET_BUFFER && u32.value > FP_MAX_BUFFER_SIZE)
            return FP_REQ_BAD_VALUE;
        if ((code == FP_IOCTL_SET_LOOPBACK || code == FP_IOCTL_SET_PROMISCUOUS) && u32.value > 1)
            return FP_REQ_BAD_VALUE;
        req->value = u32.value;
        return FP_REQ_OK;

    case FP_IOCTL_SET_EVENT:
        if (in_len != sizeof(event))
            return FP_REQ_BAD_LENGTH;
        memcpy(&event, in, sizeof(event));
        if (event.handle == 0)
            return FP_REQ_BAD_VALUE;
        req->event = event.handle;
        return FP_REQ_OK;

    case FP_IOCTL_GET_STATS:
        if (in_len != 0)
            return FP_REQ_BAD_LENGTH;
        return (out_len < sizeof(fp_stats)) ? FP_REQ_OUT_SMALL : FP_REQ_OK;

    default:
        return FP_REQ_UNKNOWN;
    }
}
