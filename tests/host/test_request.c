/*
 * Unit tests for device-control request validation and the IOCTL contract.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "request.h"
#include "test_util.h"

static void
test_contract(void)
{
    /* The values CTL_CODE() gives; changing them breaks the interface. */
    CHECK_EQ(FP_IOCTL_GET_VERSION, 0x8f052000u);
    CHECK_EQ(FP_IOCTL_LIST_ADAPTERS, 0x8f056004u);
    CHECK_EQ(FP_IOCTL_BIND, 0x8f056008u);
    CHECK_EQ(FP_IOCTL_SET_BPF, 0x8f05600cu);
    CHECK_EQ(FP_IOCTL_SET_BUFFER, 0x8f056010u);
    CHECK_EQ(FP_IOCTL_SET_MIN_TO_COPY, 0x8f056014u);
    CHECK_EQ(FP_IOCTL_SET_EVENT, 0x8f056018u);
    CHECK_EQ(FP_IOCTL_GET_STATS, 0x8f05601cu);
    CHECK_EQ(FP_IOCTL_SET_LOOPBACK, 0x8f056020u);
    CHECK_EQ(FP_IOCTL_SET_PROMISCUOUS, 0x8f056024u);

    CHECK_EQ(offsetof(fp_adapter_info, luid), 16);
    CHECK_EQ(offsetof(fp_adapter_info, if_index), 24);
    CHECK_EQ(offsetof(fp_adapter_info, medium), 28);
}

/* Checks that exactly one input length is accepted. */
static void
only_length(uint32_t code, uint32_t want, uint32_t out_len)
{
    uint8_t in[64];
    uint32_t len;
    fp_request req;

    /* Little-endian 1 in every 32-bit word: a valid value for all requests. */
    memset(in, 0, sizeof(in));
    for (len = 0; len < sizeof(in); len += 4)
        in[len] = 1;
    for (len = 0; len <= sizeof(in); len++)
        CHECK_EQ(fp_request_parse(code, (len != 0) ? in : NULL, len, out_len, &req),
                 (len == want) ? FP_REQ_OK : FP_REQ_BAD_LENGTH);
}

static void
test_lengths(void)
{
    fp_request req;
    uint32_t n;

    only_length(FP_IOCTL_GET_VERSION, 0, 16);
    only_length(FP_IOCTL_LIST_ADAPTERS, 0, 8);
    only_length(FP_IOCTL_BIND, 16, 32);
    only_length(FP_IOCTL_SET_BUFFER, 4, 0);
    only_length(FP_IOCTL_SET_MIN_TO_COPY, 4, 0);
    only_length(FP_IOCTL_SET_EVENT, 8, 0);
    only_length(FP_IOCTL_GET_STATS, 0, 16);
    only_length(FP_IOCTL_SET_LOOPBACK, 4, 0);
    only_length(FP_IOCTL_SET_PROMISCUOUS, 4, 0);

    for (n = 0; n < 16; n++) {
        CHECK_EQ(fp_request_parse(FP_IOCTL_GET_VERSION, NULL, 0, n, &req), FP_REQ_OUT_SMALL);
        CHECK_EQ(fp_request_parse(FP_IOCTL_GET_STATS, NULL, 0, n, &req), FP_REQ_OUT_SMALL);
    }

    for (n = 0; n < 32; n++) {
        static const uint8_t guid[16] = {0};

        CHECK_EQ(fp_request_parse(FP_IOCTL_BIND, guid, 16, n, &req), FP_REQ_OUT_SMALL);
    }

    /* How many adapters fit. */
    CHECK_EQ(fp_request_parse(FP_IOCTL_LIST_ADAPTERS, NULL, 0, 7, &req), FP_REQ_OUT_SMALL);
    CHECK_EQ(fp_request_parse(FP_IOCTL_LIST_ADAPTERS, NULL, 0, 8, &req), FP_REQ_OK);
    CHECK_EQ(req.list_max, 0);
    CHECK_EQ(fp_request_parse(FP_IOCTL_LIST_ADAPTERS, NULL, 0, 8 + 31, &req), FP_REQ_OK);
    CHECK_EQ(req.list_max, 0);
    CHECK_EQ(fp_request_parse(FP_IOCTL_LIST_ADAPTERS, NULL, 0, 8 + 32 * 3, &req), FP_REQ_OK);
    CHECK_EQ(req.list_max, 3);
    CHECK_EQ(fp_request_parse(FP_IOCTL_LIST_ADAPTERS, NULL, 0, UINT32_MAX, &req), FP_REQ_OK);
    CHECK((uint64_t)req.list_max * 32 + 8 <= UINT32_MAX);
}

static void
test_values(void)
{
    static uint8_t prog[(FP_BPF_MAXINSNS + 1) * 8];
    static const uint8_t guid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
    uint8_t raw[9];
    uint32_t value;
    uint64_t handle;
    fp_request req;

    CHECK_EQ(fp_request_parse(FP_IOCTL_BIND, guid, 16, 32, &req), FP_REQ_OK);
    CHECK(memcmp(req.bind.guid, guid, 16) == 0);

    /* Buffer size limit; the threshold has none. Input at an odd address. */
    value = FP_MAX_BUFFER_SIZE;
    memcpy(raw + 1, &value, 4);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BUFFER, raw + 1, 4, 0, &req), FP_REQ_OK);
    CHECK_EQ(req.value, FP_MAX_BUFFER_SIZE);
    value++;
    memcpy(raw + 1, &value, 4);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BUFFER, raw + 1, 4, 0, &req), FP_REQ_BAD_VALUE);
    CHECK_EQ(req.value, 0);
    value = UINT32_MAX;
    memcpy(raw + 1, &value, 4);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_MIN_TO_COPY, raw + 1, 4, 0, &req), FP_REQ_OK);
    CHECK_EQ(req.value, UINT32_MAX);

    /* Switches. */
    for (value = 0; value < 4; value++) {
        memcpy(raw + 1, &value, 4);
        CHECK_EQ(fp_request_parse(FP_IOCTL_SET_LOOPBACK, raw + 1, 4, 0, &req),
                 (value <= 1) ? FP_REQ_OK : FP_REQ_BAD_VALUE);
        CHECK_EQ(req.value, (value <= 1) ? value : 0);
        CHECK_EQ(fp_request_parse(FP_IOCTL_SET_PROMISCUOUS, raw + 1, 4, 0, &req),
                 (value <= 1) ? FP_REQ_OK : FP_REQ_BAD_VALUE);
        CHECK_EQ(req.value, (value <= 1) ? value : 0);
    }

    handle = 0;
    memcpy(raw + 1, &handle, 8);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_EVENT, raw + 1, 8, 0, &req), FP_REQ_BAD_VALUE);
    handle = 0x100000004ull;
    memcpy(raw + 1, &handle, 8);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_EVENT, raw + 1, 8, 0, &req), FP_REQ_OK);
    CHECK_EQ(req.event, handle);

    /* Filter programs: whole instructions, at most FP_BPF_MAXINSNS. */
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BPF, NULL, 0, 0, &req), FP_REQ_OK);
    CHECK_EQ(req.insn_count, 0);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BPF, prog, 7, 0, &req), FP_REQ_BAD_LENGTH);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BPF, prog, 8, 0, &req), FP_REQ_OK);
    CHECK_EQ(req.insn_count, 1);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BPF, prog, FP_BPF_MAXINSNS * 8, 0, &req), FP_REQ_OK);
    CHECK_EQ(req.insn_count, FP_BPF_MAXINSNS);
    CHECK_EQ(fp_request_parse(FP_IOCTL_SET_BPF, prog, sizeof(prog), 0, &req), FP_REQ_BAD_VALUE);
}

static void
test_unknown(void)
{
    uint8_t in[16] = {0};
    fp_request req;
    uint32_t low;
    unsigned known = 0;

    /* All functions, access bits and methods of our device type. */
    for (low = 0; low <= 0xffff; low++) {
        if (fp_request_parse(0x8f050000u | low, in, 16, 64, &req) != FP_REQ_UNKNOWN)
            known++;
    }
    CHECK_EQ(known, 10);
    CHECK_EQ(fp_request_parse(0, in, 16, 64, &req), FP_REQ_UNKNOWN);
}

int
main(void)
{
    test_contract();
    test_lengths();
    test_values();
    test_unknown();
    return fp_test_result("test_request");
}
