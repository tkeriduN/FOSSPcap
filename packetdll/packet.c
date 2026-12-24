/*
 * Packet.dll: handles, capture, sending and the functions that need no driver.
 *
 * The interface is WinPcap's, see include/Packet32.h. Functions return FALSE
 * and set the last error on failure.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "packet_int.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

#include "names.h"
#include "sendqueue.h"
#include "version.h"

/* Exported as data; old applications read it instead of PacketGetVersion(). */
char PacketLibraryVersion[64] = WINPCAP_VER_STRING;

static char g_driver_version[64];

static BOOLEAN
fail(DWORD error)
{
    SetLastError(error);
    return FALSE;
}

/* ---- Access to the driver ---- */

BOOL
fp_device_control(HANDLE device, DWORD code, const void *in, DWORD in_len,
                  void *out, DWORD out_len, DWORD *returned)
{
    DWORD dummy;

    /* The input is not written to; the parameter is just not declared const. */
    return DeviceIoControl(device, code, (void *)(ULONG_PTR)in, in_len, out, out_len,
                           (returned != NULL) ? returned : &dummy, NULL);
}

static HANDLE
open_and_get_version(fp_version_info *version)
{
    HANDLE device;
    DWORD returned, error;

    device = CreateFileW(FP_DEVICE_WIN32, GENERIC_READ | GENERIC_WRITE,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (device == INVALID_HANDLE_VALUE)
        return INVALID_HANDLE_VALUE;

    if (!fp_device_control(device, FP_IOCTL_GET_VERSION, NULL, 0, version, sizeof(*version), &returned))
        error = GetLastError();
    else if (returned != sizeof(*version) || version->abi != FP_ABI_VERSION)
        error = ERROR_REVISION_MISMATCH;
    else
        return device;

    CloseHandle(device);
    SetLastError(error);
    return INVALID_HANDLE_VALUE;
}

HANDLE
fp_device_open(void)
{
    fp_version_info version;

    return open_and_get_version(&version);
}

static BOOLEAN
control_u32(LPADAPTER AdapterObject, DWORD code, int value)
{
    fp_u32_req req;

    if (AdapterObject == NULL || value < 0)
        return fail(ERROR_INVALID_PARAMETER);
    req.value = (uint32_t)value;
    return (BOOLEAN)(fp_device_control(AdapterObject->hFile, code, &req, sizeof(req), NULL, 0, NULL) != 0);
}

/* ---- Versions ---- */

PCHAR
PacketGetVersion(void)
{
    return PacketLibraryVersion;
}

PCHAR
PacketGetDriverVersion(void)
{
    fp_version_info version;
    HANDLE device;

    device = open_and_get_version(&version);
    if (device != INVALID_HANDLE_VALUE) {
        CloseHandle(device);
        (void)_snprintf_s(g_driver_version, sizeof(g_driver_version), _TRUNCATE, "%u.%u.%u",
                          version.major, version.minor, version.patch);
    }
    return g_driver_version;
}

/* ---- Opening and closing ---- */

LPADAPTER
PacketOpenAdapter(PCHAR AdapterName)
{
    fp_adapter *adapter;
    fp_bind_req bind;
    fp_event_req event;
    DWORD error;

    if (AdapterName == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    adapter = (fp_adapter *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*adapter));
    if (adapter == NULL) {
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }

    /* libpcap takes ERROR_BAD_UNIT to mean "no such device". */
    if (fp_name_copy(AdapterName, adapter->pub.Name, sizeof(adapter->pub.Name)) != 0 ||
        fp_name_to_guid(adapter->pub.Name, bind.guid) != 0) {
        HeapFree(GetProcessHeap(), 0, adapter);
        SetLastError(ERROR_BAD_UNIT);
        return NULL;
    }

    adapter->pub.Flags = INFO_FLAG_NDIS_ADAPTER;
    adapter->pub.NumWrites = 1;
    adapter->pub.hFile = fp_device_open();
    if (adapter->pub.hFile == INVALID_HANDLE_VALUE) {
        error = GetLastError();
        HeapFree(GetProcessHeap(), 0, adapter);
        SetLastError(error);
        return NULL;
    }

    if (!fp_device_control(adapter->pub.hFile, FP_IOCTL_BIND, &bind, sizeof(bind),
                           &adapter->info, sizeof(adapter->info), NULL)) {
        error = GetLastError();
        if (error == ERROR_NO_SUCH_DEVICE) /* STATUS_NO_SUCH_DEVICE */
            error = ERROR_BAD_UNIT;
        goto fail_open;
    }

    /*
     * Manual reset: the driver clears it when a read has emptied the buffer. An
     * application may wait for it itself and call PacketReceivePacket() after
     * that, which must then not find the event cleared by the first wait.
     */
    adapter->pub.ReadEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (adapter->pub.ReadEvent == NULL) {
        error = GetLastError();
        goto fail_open;
    }
    event.handle = (uint64_t)(ULONG_PTR)adapter->pub.ReadEvent;
    if (!fp_device_control(adapter->pub.hFile, FP_IOCTL_SET_EVENT, &event, sizeof(event), NULL, 0, NULL)) {
        error = GetLastError();
        goto fail_open;
    }
    return &adapter->pub;

fail_open:
    PacketCloseAdapter(&adapter->pub);
    SetLastError(error);
    return NULL;
}

VOID
PacketCloseAdapter(LPADAPTER lpAdapter)
{
    if (lpAdapter == NULL)
        return;
    CloseHandle(lpAdapter->hFile);
    if (lpAdapter->ReadEvent != NULL)
        CloseHandle(lpAdapter->ReadEvent);
    HeapFree(GetProcessHeap(), 0, lpAdapter);
}

/* ---- Packet descriptors ---- */

LPPACKET
PacketAllocatePacket(void)
{
    LPPACKET packet = (LPPACKET)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(PACKET));

    if (packet == NULL)
        SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return packet;
}

VOID
PacketInitPacket(LPPACKET lpPacket, PVOID Buffer, UINT Length)
{
    if (lpPacket == NULL)
        return;
    lpPacket->Buffer = Buffer;
    lpPacket->Length = Length;
    lpPacket->ulBytesReceived = 0;
    lpPacket->bIoComplete = FALSE;
}

VOID
PacketFreePacket(LPPACKET lpPacket)
{
    if (lpPacket != NULL)
        HeapFree(GetProcessHeap(), 0, lpPacket);
}

/* ---- Capture ---- */

BOOLEAN
PacketReceivePacket(LPADAPTER AdapterObject, LPPACKET lpPacket, BOOLEAN Sync)
{
    DWORD received = 0;

    UNREFERENCED_PARAMETER(Sync);
    if (AdapterObject == NULL || lpPacket == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    lpPacket->ulBytesReceived = 0;

    /*
     * -1 means do not wait and 0 means no time limit. After a time-out the read
     * returns whatever there is, which may be nothing: that is not an error.
     */
    if (AdapterObject->ReadTimeOut != (UINT)-1) {
        if (WaitForSingleObject(AdapterObject->ReadEvent,
                                (AdapterObject->ReadTimeOut == 0) ? INFINITE : AdapterObject->ReadTimeOut) == WAIT_FAILED)
            return FALSE;
    }
    if (!ReadFile(AdapterObject->hFile, lpPacket->Buffer, lpPacket->Length, &received, NULL))
        return FALSE;
    lpPacket->ulBytesReceived = received;
    return TRUE;
}

HANDLE
PacketGetReadEvent(LPADAPTER AdapterObject)
{
    if (AdapterObject == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return NULL;
    }
    return AdapterObject->ReadEvent;
}

BOOLEAN
PacketSetReadTimeout(LPADAPTER AdapterObject, int timeout)
{
    if (AdapterObject == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    AdapterObject->ReadTimeOut = (UINT)timeout;
    return TRUE;
}

BOOLEAN
PacketSetMinToCopy(LPADAPTER AdapterObject, int nbytes)
{
    return control_u32(AdapterObject, FP_IOCTL_SET_MIN_TO_COPY, nbytes);
}

BOOLEAN
PacketSetBuff(LPADAPTER AdapterObject, int dim)
{
    return control_u32(AdapterObject, FP_IOCTL_SET_BUFFER, dim);
}

BOOLEAN
PacketSetBpf(LPADAPTER AdapterObject, struct bpf_program *fp)
{
    if (AdapterObject == NULL || fp == NULL || (fp->bf_len != 0 && fp->bf_insns == NULL))
        return fail(ERROR_INVALID_PARAMETER);

    /*
     * The driver removes the old filter when it rejects a new one, which is
     * what libpcap needs to filter by itself. A program too long to be sent at
     * all is therefore replaced by one that is certain to be rejected.
     */
    if (fp->bf_len > 0xffffffffu / sizeof(struct bpf_insn)) {
        struct bpf_insn invalid;

        memset(&invalid, 0xff, sizeof(invalid));
        (void)fp_device_control(AdapterObject->hFile, FP_IOCTL_SET_BPF, &invalid, sizeof(invalid), NULL, 0, NULL);
        return fail(ERROR_INVALID_PARAMETER);
    }
    return (BOOLEAN)(fp_device_control(AdapterObject->hFile, FP_IOCTL_SET_BPF, fp->bf_insns,
                                       fp->bf_len * (DWORD)sizeof(struct bpf_insn), NULL, 0, NULL) != 0);
}

BOOLEAN
PacketSetMode(LPADAPTER AdapterObject, int mode)
{
    if (AdapterObject == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    if (mode != PACKET_MODE_CAPT)
        return fail(ERROR_NOT_SUPPORTED);
    return TRUE;
}

/* Whether packets sent through this handle are captured by it. */
BOOLEAN
PacketSetLoopbackBehavior(LPADAPTER AdapterObject, UINT LoopbackBehavior)
{
    if (AdapterObject == NULL ||
        (LoopbackBehavior != NPF_DISABLE_LOOPBACK && LoopbackBehavior != NPF_ENABLE_LOOPBACK))
        return fail(ERROR_INVALID_PARAMETER);
    return control_u32(AdapterObject, FP_IOCTL_SET_LOOPBACK,
                       (LoopbackBehavior == NPF_ENABLE_LOOPBACK) ? FP_LOOPBACK_ON : FP_LOOPBACK_OFF);
}

/* Only ever did something for DAG cards; the filter sets the length. */
INT
PacketSetSnapLen(LPADAPTER AdapterObject, int snaplen)
{
    UNREFERENCED_PARAMETER(AdapterObject);
    UNREFERENCED_PARAMETER(snaplen);
    SetLastError(ERROR_NOT_SUPPORTED);
    return 0;
}

static BOOLEAN
get_stats(LPADAPTER AdapterObject, const struct bpf_stat *s, fp_stats *stats)
{
    if (AdapterObject == NULL || s == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    return (BOOLEAN)(fp_device_control(AdapterObject->hFile, FP_IOCTL_GET_STATS, NULL, 0,
                                       stats, sizeof(*stats), NULL) != 0);
}

/* Sets two members only: old applications pass a shorter structure. */
BOOLEAN
PacketGetStats(LPADAPTER AdapterObject, struct bpf_stat *s)
{
    fp_stats stats;

    if (!get_stats(AdapterObject, s, &stats))
        return FALSE;
    s->bs_recv = stats.received;
    s->bs_drop = stats.dropped;
    return TRUE;
}

BOOLEAN
PacketGetStatsEx(LPADAPTER AdapterObject, struct bpf_stat *s)
{
    fp_stats stats;

    if (!get_stats(AdapterObject, s, &stats))
        return FALSE;
    s->bs_recv = stats.received;
    s->bs_drop = stats.dropped;
    s->ps_ifdrop = stats.if_dropped;
    s->bs_capt = stats.captured;
    return TRUE;
}

/* ---- Adapter properties ---- */

BOOLEAN
PacketGetNetType(LPADAPTER AdapterObject, NetType *type)
{
    const fp_adapter *adapter = (const fp_adapter *)AdapterObject;

    if (adapter == NULL || type == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    type->LinkType = (UINT)adapter->info.medium;
    type->LinkSpeed = fp_link_speed(&adapter->info);
    return TRUE;
}

/*
 * Only promiscuous mode makes a difference: a capture always sees everything
 * that the computer itself receives and sends. ERROR_NOT_SUPPORTED, if the
 * adapter refuses, makes libpcap carry on without it. For traffic inside the
 * computer it is accepted and means nothing.
 */
BOOLEAN
PacketSetHwFilter(LPADAPTER AdapterObject, ULONG Filter)
{
    return control_u32(AdapterObject, FP_IOCTL_SET_PROMISCUOUS, (Filter & NDIS_PACKET_TYPE_PROMISCUOUS) != 0);
}

BOOLEAN
PacketRequest(LPADAPTER AdapterObject, BOOLEAN Set, PPACKET_OID_DATA OidData)
{
    ULONG filter;

    if (AdapterObject == NULL || OidData == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    if (!Set)
        return fp_oid_query(&((const fp_adapter *)AdapterObject)->info, OidData);
    if (OidData->Oid == OID_GEN_CURRENT_PACKET_FILTER && OidData->Length >= sizeof(filter)) {
        memcpy(&filter, OidData->Data, sizeof(filter));
        return PacketSetHwFilter(AdapterObject, filter);
    }
    return fail(ERROR_NOT_SUPPORTED);
}

BOOLEAN
PacketIsLoopbackAdapter(PCHAR AdapterName)
{
    char name[ADAPTER_NAME_LENGTH];
    uint8_t guid[16];

    return (BOOLEAN)(AdapterName != NULL && fp_name_copy(AdapterName, name, sizeof(name)) == 0 &&
                     fp_name_to_guid(name, guid) == 0 && fp_guid_is_loopback(guid));
}

int
PacketIsMonitorModeSupported(PCHAR AdapterName)
{
    UNREFERENCED_PARAMETER(AdapterName);
    return 0;
}

int
PacketSetMonitorMode(PCHAR AdapterName, int mode)
{
    UNREFERENCED_PARAMETER(AdapterName);
    UNREFERENCED_PARAMETER(mode);
    return 0;
}

int
PacketGetMonitorMode(PCHAR AdapterName)
{
    UNREFERENCED_PARAMETER(AdapterName);
    return 0;
}

/* ---- Sending ---- */

BOOLEAN
PacketSetNumWrites(LPADAPTER AdapterObject, int nwrites)
{
    if (AdapterObject == NULL || nwrites < 0)
        return fail(ERROR_INVALID_PARAMETER);
    AdapterObject->NumWrites = nwrites;
    return TRUE;
}

static BOOLEAN
send_frame(HANDLE device, const void *data, DWORD len)
{
    DWORD written;

    return (BOOLEAN)(WriteFile(device, data, len, &written, NULL) != 0);
}

/*
 * The driver copies the frame before the write returns, whatever Sync says. It
 * makes the caller wait if frames are written faster than they can be sent.
 */
BOOLEAN
PacketSendPacket(LPADAPTER AdapterObject, LPPACKET pPacket, BOOLEAN Sync)
{
    int i;

    UNREFERENCED_PARAMETER(Sync);
    if (AdapterObject == NULL || pPacket == NULL)
        return fail(ERROR_INVALID_PARAMETER);
    for (i = 0; i < AdapterObject->NumWrites; i++) {
        if (!send_frame(AdapterObject->hFile, pPacket->Buffer, pPacket->Length))
            return FALSE;
    }
    return TRUE;
}

/*
 * Waits until 'usec' microseconds after 'start'. Sleep() may take a whole tick
 * of the system timer too long, so the last part is spent polling.
 */
static void
wait_until(LONGLONG start, LONGLONG frequency, uint64_t usec)
{
    LARGE_INTEGER now;
    uint64_t elapsed, left;

    for (;;) {
        QueryPerformanceCounter(&now);
        elapsed = (uint64_t)((now.QuadPart - start) / frequency) * 1000000u +
                  (uint64_t)((now.QuadPart - start) % frequency) * 1000000u / (uint64_t)frequency;
        if (elapsed >= usec)
            return;
        left = (usec - elapsed) / 1000;
        if (left > 20)
            Sleep((DWORD)min(left - 20, 60000));
        else
            SwitchToThread();
    }
}

/*
 * Sends a queue of packets, with the time between them that their time stamps
 * say if Sync is set. Returns how much of the queue was sent, in bytes and
 * including the headers; less than Size means that there was an error.
 */
INT
PacketSendPackets(LPADAPTER AdapterObject, PVOID PacketBuff, ULONG Size, BOOLEAN Sync)
{
    LARGE_INTEGER start, frequency;
    fp_sendq_rec first, rec;
    uint32_t off, next;

    if (AdapterObject == NULL || PacketBuff == NULL || Size > INT_MAX) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return 0;
    }
    memset(&first, 0, sizeof(first));
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&start);
    for (off = 0; off < Size; off = next) {
        next = fp_sendq_next((const uint8_t *)PacketBuff, Size, off, &rec);
        if (next == 0) {
            SetLastError(ERROR_INVALID_DATA);
            break;
        }
        if (off == 0)
            first = rec;
        else if (Sync)
            wait_until(start.QuadPart, frequency.QuadPart, fp_sendq_delay(&first, &rec));
        if (!send_frame(AdapterObject->hFile, rec.data, rec.len))
            break;
    }
    return (INT)off;
}

/* ---- Parts of the WinPcap interface that are not provided ---- */

/* Kernel dump mode. */

BOOLEAN
PacketSetDumpName(LPADAPTER AdapterObject, void *name, int len)
{
    UNREFERENCED_PARAMETER(AdapterObject);
    UNREFERENCED_PARAMETER(name);
    UNREFERENCED_PARAMETER(len);
    return fail(ERROR_NOT_SUPPORTED);
}

BOOLEAN
PacketSetDumpLimits(LPADAPTER AdapterObject, UINT maxfilesize, UINT maxnpacks)
{
    UNREFERENCED_PARAMETER(AdapterObject);
    UNREFERENCED_PARAMETER(maxfilesize);
    UNREFERENCED_PARAMETER(maxnpacks);
    return fail(ERROR_NOT_SUPPORTED);
}

BOOLEAN
PacketIsDumpEnded(LPADAPTER AdapterObject, BOOLEAN sync)
{
    UNREFERENCED_PARAMETER(AdapterObject);
    UNREFERENCED_PARAMETER(sync);
    return fail(ERROR_NOT_SUPPORTED);
}

BOOL
PacketStopDriver(void)
{
    return fail(ERROR_NOT_SUPPORTED);
}

/* The "OEM" start functions exist only so that old binaries still load. */

BOOLEAN
PacketStartOem(PCHAR errorString, UINT errorStringLength)
{
    if (errorString != NULL && errorStringLength > 0)
        errorString[0] = '\0';
    return TRUE;
}

BOOLEAN
PacketStartOemEx(PCHAR errorString, UINT errorStringLength, ULONG flags)
{
    UNREFERENCED_PARAMETER(flags);
    return PacketStartOem(errorString, errorStringLength);
}

PAirpcapHandle
PacketGetAirPcapHandle(LPADAPTER AdapterObject)
{
    UNREFERENCED_PARAMETER(AdapterObject);
    return NULL;
}
