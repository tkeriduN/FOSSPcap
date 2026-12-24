/*
 * Unit tests for adapter names.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "fosspcap/ioctl.h"
#include "names.h"
#include "test_util.h"

#include <stdlib.h>

#define TEXT_GUID "{E06B9A78-E24F-41A5-8C86-908362D4FAB2}"

/* The same GUID as Windows stores it. */
static const uint8_t bytes[16] = {
    0x78, 0x9a, 0x6b, 0xe0, 0x4f, 0xe2, 0xa5, 0x41,
    0x8c, 0x86, 0x90, 0x83, 0x62, 0xd4, 0xfa, 0xb2,
};

/* Parses from an exact-size heap copy, so that ASan sees any over-read. */
static int
parse(const char *s, uint8_t guid[16])
{
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    int rc;

    if (copy == NULL)
        abort();
    memcpy(copy, s, n);
    rc = fp_name_to_guid(copy, guid);
    free(copy);
    return rc;
}

static void
test_guid(void)
{
    static const char full[] = "\\Device\\NPF_" TEXT_GUID;
    static const char *good[] = {
        "\\Device\\NPF_" TEXT_GUID,
        "\\DEVICE\\npf_{e06b9a78-e24f-41a5-8c86-908362d4fab2}",
        "NPF_" TEXT_GUID,
        "\\Device\\" TEXT_GUID,
        TEXT_GUID,
    };
    char name[FP_NAME_SIZE], bad[sizeof(full) + 1];
    uint8_t guid[16];
    size_t i;

    CHECK_EQ(sizeof(full), FP_NAME_SIZE);
    for (i = 0; i < sizeof(good) / sizeof(good[0]); i++) {
        memset(guid, 0, sizeof(guid));
        CHECK_EQ(parse(good[i], guid), 0);
        CHECK(memcmp(guid, bytes, 16) == 0);
    }
    fp_guid_to_name(bytes, name);
    CHECK(strcmp(name, full) == 0);

    CHECK(parse("", guid) != 0);
    CHECK(parse("1", guid) != 0);
    CHECK(parse("rpcap://\\Device\\NPF_" TEXT_GUID, guid) != 0);

    /* Truncated at every position, one character wrong, one too many. */
    for (i = 0; i < sizeof(full) - 1; i++) {
        memcpy(bad, full, sizeof(full));
        bad[i] = '\0';
        CHECK(parse(bad, guid) != 0);
        memcpy(bad, full, sizeof(full));
        bad[i] = 'x';
        CHECK(parse(bad, guid) != 0);
    }
    memcpy(bad, full, sizeof(full));
    bad[sizeof(full) - 1] = 'x';
    bad[sizeof(full)] = '\0';
    CHECK(parse(bad, guid) != 0);
}

/* The adapter that has a name of its own. */
static void
test_loopback(void)
{
    static const struct {
        uint32_t a;
        uint16_t b, c;
        uint8_t  d[8];
    } as_windows = FP_LOOP_ADAPTER_GUID;
    static const char *const bad[] = {
        "\\Device\\NPF_", "\\Device\\NPF_Loopbac", "\\Device\\NPF_Loopback2", "\\Device\\NPF_{Loopback}", "Loopback",
        "\\Device\\", "\\Device\\NPF_\\Device\\NPF_Loopback",
    };
    char name[FP_NAME_SIZE];
    uint8_t guid[16];
    size_t i;

    CHECK_EQ(sizeof(as_windows), 16);
    memset(guid, 0, sizeof(guid));
    CHECK_EQ(parse("\\Device\\NPF_Loopback", guid), 0);
    CHECK(memcmp(guid, &as_windows, 16) == 0);
    CHECK(fp_guid_is_loopback(guid));
    CHECK(!fp_guid_is_loopback(bytes));
    fp_guid_to_name(guid, name);
    CHECK(strcmp(name, "\\Device\\NPF_Loopback") == 0);

    memset(guid, 0, sizeof(guid));
    CHECK_EQ(parse("\\device\\npf_loopback", guid), 0);
    CHECK(fp_guid_is_loopback(guid));
    for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(parse(bad[i], guid) != 0);
}

static void
test_copy(void)
{
    static const char wide[] = "\\\0D\0e\0v\0\0"; /* UTF-16LE "\Dev" */
    static const char high[] = "\\\0D\1e\0\0";
    char out[8];

    CHECK_EQ(fp_name_copy("\\Dev", out, sizeof(out)), 0);
    CHECK(strcmp(out, "\\Dev") == 0);
    CHECK_EQ(fp_name_copy(wide, out, sizeof(out)), 0);
    CHECK(strcmp(out, "\\Dev") == 0);

    /* tcpdump passes "-i 1" on as a name: not mistaken for UTF-16. */
    CHECK_EQ(fp_name_copy("1", out, sizeof(out)), 0);
    CHECK(strcmp(out, "1") == 0);
    CHECK_EQ(fp_name_copy("", out, sizeof(out)), 0);
    CHECK(strcmp(out, "") == 0);

    CHECK_EQ(fp_name_copy("1234567", out, sizeof(out)), 0);
    CHECK(fp_name_copy("12345678", out, sizeof(out)) != 0);
    CHECK(strcmp(out, "") == 0);
    CHECK(fp_name_copy(high, out, sizeof(out)) != 0);
    CHECK(fp_name_copy("\\D\xe9v", out, sizeof(out)) != 0);
    CHECK(fp_name_copy("x", out, 0) != 0);
}

static void
test_format(void)
{
    static const char want[] = "aa\0b\0\0First\0b\0"; /* and the final null */
    fp_name_entry entries[2];
    char *exact, out[64];

    memset(entries, 0, sizeof(entries));
    strcpy(entries[0].name, "aa");
    strcpy(entries[0].desc, "First");
    strcpy(entries[1].name, "b"); /* no description */

    CHECK_EQ(fp_names_format(entries, 0, out, sizeof(out)), 0);
    CHECK_EQ(fp_names_format(entries, 2, NULL, 0), sizeof(want));

    memset(out, 'x', sizeof(out));
    CHECK_EQ(fp_names_format(entries, 2, out, sizeof(want) - 1), sizeof(want));
    CHECK_EQ(out[0], 'x');

    exact = (char *)malloc(sizeof(want));
    CHECK(exact != NULL);
    if (exact != NULL) {
        CHECK_EQ(fp_names_format(entries, 2, exact, sizeof(want)), sizeof(want));
        CHECK(memcmp(exact, want, sizeof(want)) == 0);
    }
    free(exact);
}

int
main(void)
{
    test_guid();
    test_loopback();
    test_copy();
    test_format();
    return fp_test_result("test_names");
}
