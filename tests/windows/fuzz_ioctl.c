/*
 * Sends random requests to the driver's control device from several threads.
 * What it tests is that the system survives; run it under Driver Verifier.
 *
 *   fuzz_ioctl <seconds> [adapter GUID | loopback]
 *
 * With a GUID it also sends random frames on that adapter, as fast as possible,
 * and turns promiscuous mode on and off. Two more threads then make requests on
 * handles that are being closed.
 * Use an adapter without a network behind it, or "loopback": then the frames are
 * packets from the computer to itself, random but for their addresses.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <windows.h>
#include <objbase.h>

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fosspcap/ioctl.h"

#define THREADS 4
#define SLOTS   8
#define SEND_SLOTS 3 /* the first ones, which are only bound to the adapter for sending */
#define BUFSIZE 0x40000u
#define MAX_ADAPTERS 16

/* Handles shared by all threads. The lock only protects the slot. */
static struct {
    SRWLOCK lock;
    HANDLE  handle;
} g_slots[SLOTS];

static fp_adapter_info g_adapters[MAX_ADAPTERS];
static uint32_t g_adapter_count;
static uint8_t g_send_guid[16];
static int g_sending;
static int g_loopback; /* sending inside the computer */
static ULONGLONG g_end;
static uint32_t g_seed;
static volatile LONG64 g_requests, g_succeeded, g_sent;

static uint32_t
next(uint32_t *state)
{
    uint32_t x = *state;

    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *state = x;
    return x;
}

static HANDLE
open_device(void)
{
    return CreateFileW(FP_DEVICE_WIN32, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                       NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
}

static BOOL
finish(HANDLE device, OVERLAPPED *ov, BOOL ok, DWORD *n)
{
    if (!ok && GetLastError() == ERROR_IO_PENDING)
        ok = GetOverlappedResult(device, ov, n, TRUE);
    InterlockedIncrement64(&g_requests);
    if (ok)
        InterlockedIncrement64(&g_succeeded);
    return ok;
}

static BOOL
control(HANDLE device, HANDLE done, DWORD code, void *in, DWORD in_len, void *out, DWORD out_len, DWORD *n)
{
    OVERLAPPED ov;

    memset(&ov, 0, sizeof(ov));
    ov.hEvent = done;
    *n = 0;
    return finish(device, &ov, DeviceIoControl(device, code, in, in_len, out, out_len, n, &ov), n);
}

static uint32_t
random_length(uint32_t *rng)
{
    switch (next(rng) % 4) {
    case 0: return next(rng) % 5;
    case 1: return next(rng) % 64;
    case 2: return next(rng) % 4097;
    default: return next(rng) % (BUFSIZE + 1);
    }
}

/* Fills 'in' with something the request may accept, and returns its length. */
static uint32_t
plausible_input(uint32_t *rng, DWORD code, uint8_t *in, HANDLE event, int send_slot)
{
    /* ldh [12]; jeq #0x800, 0, 1; ret #65535; ret #0 */
    static const uint16_t program[4][4] = {
        {0x28, 0x0000, 12, 0}, {0x15, 0x0100, 0x800, 0}, {0x06, 0, 0xffff, 0}, {0x06, 0, 0, 0},
    };
    fp_event_req event_req;
    fp_u32_req value;

    switch (code) {
    case FP_IOCTL_BIND:
        if (send_slot) {
            memcpy(in, g_send_guid, 16);
            return 16;
        }
        if (g_adapter_count == 0)
            return 0;
        memcpy(in, g_adapters[next(rng) % g_adapter_count].guid, 16);
        return 16;
    case FP_IOCTL_SET_BPF:
        memcpy(in, program, sizeof(program));
        if (next(rng) % 2 == 0)
            in[next(rng) % sizeof(program)] = (uint8_t)next(rng);
        return sizeof(program);
    case FP_IOCTL_SET_BUFFER:
        /* Too large, or small enough not to exhaust the memory of a VM. */
        value.value = (next(rng) % 16 == 0) ? next(rng) | FP_MAX_BUFFER_SIZE | 1u : next(rng) % 0x400000u;
        memcpy(in, &value, sizeof(value));
        return sizeof(value);
    case FP_IOCTL_SET_MIN_TO_COPY:
        value.value = next(rng) >> (next(rng) % 32);
        memcpy(in, &value, sizeof(value));
        return sizeof(value);
    case FP_IOCTL_SET_EVENT:
        /* Invalid ones are high, so as not to hit the program's own handles. */
        event_req.handle = (next(rng) % 2 == 0) ? (uint64_t)(ULONG_PTR)event
                                                : ((uint64_t)next(rng) << 32) | next(rng) | 0x10000000u;
        memcpy(in, &event_req, sizeof(event_req));
        return sizeof(event_req);
    case FP_IOCTL_SET_PROMISCUOUS:
        /* Adapters with a network are left alone. */
        if (!send_slot)
            return 0;
        value.value = next(rng) % 3;
        memcpy(in, &value, sizeof(value));
        return sizeof(value);
    case FP_IOCTL_SET_LOOPBACK:
        value.value = next(rng) % 3;
        memcpy(in, &value, sizeof(value));
        return sizeof(value);
    default:
        return 0;
    }
}

/*
 * A packet from the computer to itself, of 'len' bytes. The start is random, but
 * the source is not: answers to it must not leave the computer.
 */
static void
loopback_packet(uint32_t *rng, uint8_t *p, uint32_t len)
{
    uint8_t *ip = p + 4;
    uint32_t family = (next(rng) % 2 == 0) ? 2u : 24u, i;

    if (len < 44)
        return; /* refused, whatever it contains */
    for (i = 0; i < len && i < 100; i++)
        p[i] = (uint8_t)next(rng);
    memcpy(p, &family, 4);
    len -= 4;
    if (family == 2) {
        ip[0] = (next(rng) % 8 == 0) ? (uint8_t)next(rng) : 0x45;
        ip[2] = (uint8_t)(len >> 8);
        ip[3] = (uint8_t)len;
        if (next(rng) % 4 != 0)
            ip[6] = ip[7] = 0; /* not a fragment */
        memcpy(ip + 12, "\x7f\0\0\1\x7f\0\0\1", 8);
    } else {
        ip[0] = (next(rng) % 8 == 0) ? (uint8_t)next(rng) : 0x60;
        ip[4] = (uint8_t)((len - 40) >> 8);
        ip[5] = (uint8_t)(len - 40);
        memset(ip + 8, 0, 32);
        ip[23] = ip[39] = 1;
    }
    if (next(rng) % 16 == 0)
        p[next(rng) % 8] = (uint8_t)next(rng); /* family, version or a length */
}

static DWORD WINAPI
worker(void *param)
{
    static const DWORD codes[] = {
        FP_IOCTL_GET_VERSION, FP_IOCTL_LIST_ADAPTERS, FP_IOCTL_BIND, FP_IOCTL_SET_BPF,
        FP_IOCTL_SET_BUFFER, FP_IOCTL_SET_MIN_TO_COPY, FP_IOCTL_SET_EVENT, FP_IOCTL_GET_STATS,
        FP_IOCTL_SET_LOOPBACK, FP_IOCTL_SET_PROMISCUOUS,
    };
    uint32_t rng = g_seed + 0x9e3779b9u * (1u + (uint32_t)(ULONG_PTR)param);
    uint8_t *in = (uint8_t *)malloc(BUFSIZE), *out = (uint8_t *)malloc(BUFSIZE);
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL), event = CreateEventW(NULL, TRUE, FALSE, NULL);
    uint32_t in_len, out_len, i, slot;
    int send_slot;
    OVERLAPPED ov;
    DWORD code, n;

    if (in == NULL || out == NULL || done == NULL || event == NULL)
        return 1;
    if (rng == 0)
        rng = 1;

    while (GetTickCount64() < g_end) {
        slot = next(&rng) % SLOTS;
        send_slot = g_sending && slot < SEND_SLOTS;

        if (next(&rng) % 64 == 0) {
            AcquireSRWLockExclusive(&g_slots[slot].lock);
            if (g_slots[slot].handle != INVALID_HANDLE_VALUE)
                CloseHandle(g_slots[slot].handle);
            g_slots[slot].handle = open_device();
            ReleaseSRWLockExclusive(&g_slots[slot].lock);
            continue;
        }

        AcquireSRWLockShared(&g_slots[slot].lock);
        if (g_slots[slot].handle == INVALID_HANDLE_VALUE) {
            ReleaseSRWLockShared(&g_slots[slot].lock);
            continue;
        }
        out_len = random_length(&rng);
        if (send_slot && next(&rng) % 2 == 0) {
            /* Mostly of a length that is accepted. */
            in_len = (next(&rng) % 8 == 0) ? random_length(&rng) : 14 + next(&rng) % 1501;
            for (i = 0; i < in_len && i < 64; i++)
                in[i] = (uint8_t)next(&rng);
            if (g_loopback)
                loopback_packet(&rng, in, in_len);
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = done;
            n = 0;
            if (finish(g_slots[slot].handle, &ov, WriteFile(g_slots[slot].handle, in, in_len, &n, &ov), &n))
                InterlockedIncrement64(&g_sent);
        } else if (next(&rng) % 4 == 0) {
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = done;
            n = 0;
            finish(g_slots[slot].handle, &ov, ReadFile(g_slots[slot].handle, out, out_len, &n, &ov), &n);
        } else {
            code = codes[next(&rng) % (sizeof(codes) / sizeof(codes[0]))];
            if (next(&rng) % 4 != 0) {
                in_len = plausible_input(&rng, code, in, event, send_slot);
            } else {
                in_len = random_length(&rng);
                for (i = 0; i < in_len && i < 512; i++)
                    in[i] = (uint8_t)next(&rng);
            }
            if (next(&rng) % 16 == 0)
                code ^= 1u << (next(&rng) % 32);
            control(g_slots[slot].handle, done, code, in, in_len, out, out_len, &n);
        }
        ReleaseSRWLockShared(&g_slots[slot].lock);
    }
    CloseHandle(done);
    CloseHandle(event);
    free(in);
    free(out);
    return 0;
}

/* ---- Requests on a handle that is being closed ---- */

static struct {
    HANDLE        handle;
    DWORD         code;
    volatile LONG round;    /* the closing thread has prepared this one */
    volatile LONG answered; /* the requesting thread is done with this one */
    volatile LONG stop;
    LONG          refused;
} g_race;

static DWORD WINAPI
race_requests(void *param)
{
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    fp_u32_req on = {1};
    fp_adapter_info info;
    LONG round = 0;
    DWORD n;
    BOOL ok;

    (void)param;
    if (done == NULL)
        return 1;
    for (;;) {
        while (g_race.round == round && !g_race.stop)
            YieldProcessor();
        if (g_race.stop)
            break;
        round++;
        if (g_race.code == FP_IOCTL_BIND)
            ok = control(g_race.handle, done, FP_IOCTL_BIND, g_send_guid, 16, &info, sizeof(info), &n);
        else
            ok = control(g_race.handle, done, FP_IOCTL_SET_PROMISCUOUS, &on, sizeof(on), NULL, 0, &n);
        if (!ok)
            g_race.refused++;
        InterlockedExchange(&g_race.answered, round);
    }
    CloseHandle(done);
    return 0;
}

/*
 * The handle has no lock here, unlike above: the request may come before,
 * during or after the close. No other handle that the thread could hit by
 * mistake is bound to an adapter with a network.
 */
static DWORD WINAPI
race_closes(void *param)
{
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    uint32_t rng = g_seed | 1u, wait;
    fp_adapter_info info;
    DWORD n;

    (void)param;
    if (done == NULL) {
        InterlockedExchange(&g_race.stop, 1);
        return 1;
    }
    while (GetTickCount64() < g_end) {
        g_race.handle = open_device();
        if (g_race.handle == INVALID_HANDLE_VALUE)
            continue;
        g_race.code = (next(&rng) % 2 == 0) ? FP_IOCTL_BIND : FP_IOCTL_SET_PROMISCUOUS;
        if (g_race.code != FP_IOCTL_BIND)
            control(g_race.handle, done, FP_IOCTL_BIND, g_send_guid, 16, &info, sizeof(info), &n);
        InterlockedIncrement(&g_race.round);
        for (wait = next(&rng) % 2048; wait != 0; wait--)
            YieldProcessor();
        CloseHandle(g_race.handle);
        while (g_race.answered != g_race.round)
            YieldProcessor();
    }
    InterlockedExchange(&g_race.stop, 1);
    CloseHandle(done);
    return 0;
}

int
main(int argc, char **argv)
{
    static uint8_t list[sizeof(fp_adapter_list) + MAX_ADAPTERS * sizeof(fp_adapter_info)];
    fp_adapter_list header;
    fp_version_info version;
    WCHAR text[64];
    static const CLSID loopback = FP_LOOP_ADAPTER_GUID;
    CLSID guid;
    HANDLE threads[THREADS + 2], device, done;
    DWORD n, code, count = THREADS;
    uintptr_t i;
    int failed = 0;

    if (argc < 2) {
        printf("usage: fuzz_ioctl <seconds> [adapter GUID | loopback]\n");
        return 2;
    }
    if (argc > 2) {
        g_loopback = strcmp(argv[2], "loopback") == 0;
        if (g_loopback) {
            guid = loopback;
        } else if (MultiByteToWideChar(CP_ACP, 0, argv[2], -1, text, 64) == 0 || CLSIDFromString(text, &guid) != S_OK) {
            printf("not a GUID: %s\n", argv[2]);
            return 2;
        }
        memcpy(g_send_guid, &guid, 16);
        g_sending = 1;
    }
    g_seed = (uint32_t)GetTickCount64();
    printf("seed %u\n", g_seed);

    done = CreateEventW(NULL, TRUE, FALSE, NULL);
    device = open_device();
    if (done == NULL || device == INVALID_HANDLE_VALUE) {
        printf("cannot open the device: error %lu\n", GetLastError());
        return 1;
    }
    if (!control(device, done, FP_IOCTL_LIST_ADAPTERS, NULL, 0, list, sizeof(list), &n)) {
        printf("cannot list the adapters: error %lu\n", GetLastError());
        return 1;
    }
    memcpy(&header, list, sizeof(header));
    g_adapter_count = header.count;
    memcpy(g_adapters, list + sizeof(header), header.count * sizeof(g_adapters[0]));
    printf("%u adapters\n", g_adapter_count);
    fflush(stdout);

    for (i = 0; i < SLOTS; i++) {
        InitializeSRWLock(&g_slots[i].lock);
        g_slots[i].handle = open_device();
    }
    g_end = GetTickCount64() + 1000ull * strtoul(argv[1], NULL, 0);
    for (i = 0; i < THREADS; i++) {
        threads[i] = CreateThread(NULL, 0, worker, (void *)i, 0, NULL);
        if (threads[i] == NULL)
            return 1;
    }
    if (g_sending) {
        threads[count++] = CreateThread(NULL, 0, race_requests, NULL, 0, NULL);
        threads[count++] = CreateThread(NULL, 0, race_closes, NULL, 0, NULL);
        if (threads[count - 1] == NULL || threads[count - 2] == NULL)
            return 1;
    }
    WaitForMultipleObjects(count, threads, TRUE, INFINITE);
    for (i = 0; i < count; i++) {
        if (!GetExitCodeThread(threads[i], &code) || code != 0)
            failed = 1;
    }

    /* The driver must still answer. */
    if (!control(device, done, FP_IOCTL_GET_VERSION, NULL, 0, &version, sizeof(version), &n) ||
        version.abi != FP_ABI_VERSION)
        failed = 1;
    if (g_sending && g_sent == 0)
        failed = 1;
    if (g_sending)
        printf("%ld handles closed during a request, which was refused %ld times\n", g_race.round, g_race.refused);
    printf("%lld requests, %lld succeeded, %lld frames sent: %s\n", g_requests, g_succeeded, g_sent,
           failed ? "FAIL" : "PASS");
    return failed;
}
