/*
 * Adapter names and the list format of PacketGetAdapterNames(), without any
 * Windows dependency so that they can be tested elsewhere.
 *
 * An adapter is called "\Device\NPF_{GUID}". The prefix is inherited from
 * WinPcap; applications expect it and some of them remove it to get at the GUID.
 * The one for traffic inside the computer is called "\Device\NPF_Loopback",
 * which is the name that Nmap and Wireshark know.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_NAMES_H
#define FOSSPCAP_NAMES_H

#include <stddef.h>
#include <stdint.h>

/* Length of an adapter name, including the terminating null character. */
#define FP_NAME_SIZE 51

/*
 * Copies a name given by an application to 'dst' and terminates it. Old
 * applications pass UTF-16 where the interface says char: that is recognised by
 * the null byte after the leading backslash. Returns 0, or -1 if the name does
 * not fit or has characters outside ASCII.
 */
int fp_name_copy(const char *name, char *dst, size_t dstsize);

/*
 * Extracts the GUID, in the memory layout of the Windows GUID structure on a
 * little-endian machine. Returns 0, or -1 if this is not an adapter name. Upper
 * and lower case are equivalent.
 */
int fp_name_to_guid(const char *name, uint8_t guid[16]);

/* Whether this is the adapter for traffic inside the computer. */
int fp_guid_is_loopback(const uint8_t guid[16]);

/* The canonical name of an adapter. */
void fp_guid_to_name(const uint8_t guid[16], char name[FP_NAME_SIZE]);

typedef struct fp_name_entry {
    char name[FP_NAME_SIZE];
    char desc[256];
} fp_name_entry;

/*
 * Writes all names, an empty string, all descriptions and an empty string.
 * Returns the size that takes, and writes nothing if 'dst' is NULL or smaller.
 * Empty descriptions are replaced by the name, since an empty string would end
 * the list early. Returns 0 if there are no entries.
 */
size_t fp_names_format(const fp_name_entry *entries, size_t count, char *dst, size_t dstsize);

#endif /* FOSSPCAP_NAMES_H */
