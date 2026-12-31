/*
 * Portability layer for the FOSSPcap core.
 *
 * Everything in core/ is plain C with no operating-system dependencies, so the
 * same source is compiled into the kernel driver and into host unit tests.
 * Only the headers below are used.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#ifndef FOSSPCAP_CORE_PORT_H
#define FOSSPCAP_CORE_PORT_H

#if defined(_KERNEL_MODE)
/*
 * Windows kernel build (the compiler defines _KERNEL_MODE under /kernel).
 * The compiler's <stdint.h> cannot be mixed with the kernel CRT headers, so
 * the fixed-width types are taken from <basetsd.h> instead.
 */
#include <stddef.h>
#include <string.h>
#include <basetsd.h>
typedef UINT8  uint8_t;
typedef UINT16 uint16_t;
typedef INT32  int32_t;
typedef UINT32 uint32_t;
typedef UINT64 uint64_t;
#ifndef UINT32_MAX
#define UINT32_MAX 0xffffffffu
#endif
#else
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#endif

#define FP_STATIC_ASSERT(cond, name) typedef char fp_static_assert_##name[(cond) ? 1 : -1]

/*
 * Reads 'len' bytes of a packet starting at byte 'off' into 'dst'.
 * Returns 0 on success and nonzero if the bytes cannot be provided.
 *
 * Packets in the kernel are chains of buffers, not one flat array; a callback
 * of this type hides that from the core.
 */
typedef int (*fp_read_fn)(void *ctx, uint32_t off, uint32_t len, uint8_t *dst);

#endif /* FOSSPCAP_CORE_PORT_H */
