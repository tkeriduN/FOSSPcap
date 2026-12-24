/*
 * Adapter names. See names.h.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "names.h"

#include <string.h>

/*
 * Position in the 16 bytes of each pair of digits in the text form
 * 00112233-4455-6677-8899-aabbccddeeff: the first three groups are
 * little-endian integers, the rest are plain bytes.
 */
static const uint8_t byte_order[16] = { 3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15 };

/* FP_LOOP_ADAPTER_GUID. */
static const uint8_t loopback_guid[16] = {
    0xc5, 0x55, 0x68, 0x6a, 0x5e, 0x46, 0x3f, 0x4a, 0xb2, 0x88, 0xaf, 0x40, 0x88, 0xec, 0x4d, 0x60,
};
static const char loopback_name[] = "\\Device\\NPF_Loopback";

/* Whether a dash precedes the pair of digits with this number. */
static int
dash_before(int pair)
{
    return pair == 4 || pair == 6 || pair == 8 || pair == 10;
}

static int
hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* Skips 'prefix' (given in lower case) if 's' starts with it. */
static const char *
skip_prefix(const char *s, const char *prefix)
{
    const char *p = s;
    char c;

    for (; *prefix != '\0'; prefix++, p++) {
        c = *p;
        if (c >= 'A' && c <= 'Z')
            c = (char)(c - 'A' + 'a');
        if (c != *prefix)
            return s;
    }
    return p;
}

int
fp_name_copy(const char *name, char *dst, size_t dstsize)
{
    size_t step, i;

    if (dstsize == 0)
        return -1;
    dst[0] = '\0';
    step = (name[0] == '\\' && name[1] == '\0') ? 2 : 1;

    for (i = 0; i < dstsize; i++) {
        const char *c = name + i * step;

        if ((unsigned char)c[0] > 0x7e || (step == 2 && c[1] != '\0'))
            break;
        dst[i] = c[0];
        if (c[0] == '\0')
            return 0;
    }
    dst[0] = '\0';
    return -1;
}

int
fp_name_to_guid(const char *name, uint8_t guid[16])
{
    const char *p = name;
    int pair, high, low;

    p = skip_prefix(p, "\\device\\");
    p = skip_prefix(p, "npf_");
    if (p != name && *skip_prefix(p, "loopback") == '\0' && *p != '\0') {
        memcpy(guid, loopback_guid, sizeof(loopback_guid));
        return 0;
    }
    if (*p++ != '{')
        return -1;
    for (pair = 0; pair < 16; pair++) {
        if (dash_before(pair) && *p++ != '-')
            return -1;
        high = hex_value(p[0]);
        if (high < 0)
            return -1;
        low = hex_value(p[1]);
        if (low < 0)
            return -1;
        guid[byte_order[pair]] = (uint8_t)(high * 16 + low);
        p += 2;
    }
    return (p[0] == '}' && p[1] == '\0') ? 0 : -1;
}

int
fp_guid_is_loopback(const uint8_t guid[16])
{
    return memcmp(guid, loopback_guid, sizeof(loopback_guid)) == 0;
}

void
fp_guid_to_name(const uint8_t guid[16], char name[FP_NAME_SIZE])
{
    static const char digits[] = "0123456789ABCDEF";
    static const char prefix[] = "\\Device\\NPF_{";
    char *p = name;
    uint8_t value;
    int pair;

    if (fp_guid_is_loopback(guid)) {
        memcpy(name, loopback_name, sizeof(loopback_name));
        return;
    }
    memcpy(p, prefix, sizeof(prefix) - 1);
    p += sizeof(prefix) - 1;
    for (pair = 0; pair < 16; pair++) {
        if (dash_before(pair))
            *p++ = '-';
        value = guid[byte_order[pair]];
        *p++ = digits[value >> 4];
        *p++ = digits[value & 15];
    }
    *p++ = '}';
    *p = '\0';
}

static const char *
entry_desc(const fp_name_entry *entry)
{
    return (entry->desc[0] != '\0') ? entry->desc : entry->name;
}

size_t
fp_names_format(const fp_name_entry *entries, size_t count, char *dst, size_t dstsize)
{
    size_t need = 2, i, n;

    if (count == 0)
        return 0;
    for (i = 0; i < count; i++)
        need += strlen(entries[i].name) + 1 + strlen(entry_desc(&entries[i])) + 1;
    if (dst == NULL || dstsize < need)
        return need;

    for (i = 0; i < count; i++) {
        n = strlen(entries[i].name) + 1;
        memcpy(dst, entries[i].name, n);
        dst += n;
    }
    *dst++ = '\0';
    for (i = 0; i < count; i++) {
        n = strlen(entry_desc(&entries[i])) + 1;
        memcpy(dst, entry_desc(&entries[i]), n);
        dst += n;
    }
    *dst = '\0';
    return need;
}
