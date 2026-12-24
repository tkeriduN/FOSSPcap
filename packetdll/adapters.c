/*
 * Packet.dll: listing adapters and describing them.
 *
 * The driver decides which adapters exist, because those are the ones it can
 * capture on. Everything else about them comes from the IP Helper API.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "packet_int.h"

#include <stddef.h>
#include <string.h>

#include "names.h"

static BOOL
get_if_row(ULONGLONG luid, MIB_IF_ROW2 *row)
{
    DWORD error;

    memset(row, 0, sizeof(*row));
    row->InterfaceLuid.Value = luid;
    error = GetIfEntry2(row);
    if (error != NO_ERROR) {
        SetLastError(error);
        return FALSE;
    }
    return TRUE;
}

ULONGLONG
fp_link_speed(const fp_adapter_info *info)
{
    MIB_IF_ROW2 row;

    if (!get_if_row(info->luid, &row) || row.ReceiveLinkSpeed == (ULONG64)-1)
        return 0;
    return row.ReceiveLinkSpeed;
}

/*
 * Asks the driver for its adapters. Returns a block to be freed with
 * HeapFree(), or NULL with the last error set.
 */
static fp_adapter_list *
list_adapters(void)
{
    fp_adapter_list *list;
    DWORD size, returned, error;
    uint32_t room = 32;
    HANDLE device;

    device = fp_device_open();
    if (device == INVALID_HANDLE_VALUE)
        return NULL;

    for (;;) {
        size = (DWORD)(sizeof(*list) + room * sizeof(fp_adapter_info));
        list = (fp_adapter_list *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
        if (list == NULL) {
            error = ERROR_NOT_ENOUGH_MEMORY;
            break;
        }
        if (!fp_device_control(device, FP_IOCTL_LIST_ADAPTERS, NULL, 0, list, size, &returned)) {
            error = GetLastError();
            break;
        }
        if (list->total <= list->count) {
            CloseHandle(device);
            return list;
        }
        /* Adapters may appear between two calls, so leave some room. */
        room = list->total + 8;
        HeapFree(GetProcessHeap(), 0, list);
    }

    if (list != NULL)
        HeapFree(GetProcessHeap(), 0, list);
    CloseHandle(device);
    SetLastError(error);
    return NULL;
}

BOOLEAN
PacketGetAdapterNames(PCHAR pStr, PULONG BufferSize)
{
    fp_adapter_list *list;
    const fp_adapter_info *info;
    fp_name_entry *entries = NULL;
    MIB_IF_ROW2 row;
    size_t need = 0;
    ULONG room;
    uint32_t i;

    if (BufferSize == NULL) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    room = *BufferSize;
    *BufferSize = 0;

    list = list_adapters();
    if (list == NULL)
        return FALSE;
    info = (const fp_adapter_info *)(list + 1);

    if (list->count != 0) {
        entries = (fp_name_entry *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                                             list->count * sizeof(*entries));
        if (entries == NULL) {
            HeapFree(GetProcessHeap(), 0, list);
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (i = 0; i < list->count; i++) {
            fp_guid_to_name(info[i].guid, entries[i].name);
            /* What Wireshark shows. Windows calls it a software interface. */
            if (fp_guid_is_loopback(info[i].guid))
                strcpy_s(entries[i].desc, sizeof(entries[i].desc), "Adapter for loopback capture");
            /* In the ANSI code page, as WinPcap did it. */
            else if (!get_if_row(info[i].luid, &row) ||
                WideCharToMultiByte(CP_ACP, 0, row.Description, -1, entries[i].desc,
                                    (int)sizeof(entries[i].desc), NULL, NULL) == 0)
                entries[i].desc[0] = '\0';
        }
        need = fp_names_format(entries, list->count, pStr, room);
        HeapFree(GetProcessHeap(), 0, entries);
    }
    HeapFree(GetProcessHeap(), 0, list);

    /*
     * Callers ask for the size first. Size 0 with this error is how "there are
     * no adapters" is reported.
     */
    *BufferSize = (ULONG)need;
    if (need == 0 || pStr == NULL || room < need) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    return TRUE;
}

static void
fill_address(npf_if_addr *entry, const IP_ADAPTER_UNICAST_ADDRESS *address)
{
    const struct sockaddr_in *from;
    struct sockaddr_in *to;
    ULONG mask;

    memset(entry, 0, sizeof(*entry));
    memcpy(&entry->IPAddress, address->Address.lpSockaddr,
           min((size_t)address->Address.iSockaddrLength, sizeof(entry->IPAddress)));

    /* For IPv6 there is no mask or broadcast address, as with WinPcap. */
    if (address->Address.lpSockaddr->sa_family != AF_INET)
        return;

    if (address->OnLinkPrefixLength == 0)
        mask = 0;
    else if (address->OnLinkPrefixLength >= 32)
        mask = 0xffffffffu;
    else
        mask = htonl(0xffffffffu << (32 - address->OnLinkPrefixLength));

    from = (const struct sockaddr_in *)address->Address.lpSockaddr;
    to = (struct sockaddr_in *)&entry->SubnetMask;
    to->sin_family = AF_INET;
    to->sin_addr.s_addr = mask;
    to = (struct sockaddr_in *)&entry->Broadcast;
    to->sin_family = AF_INET;
    to->sin_addr.s_addr = from->sin_addr.s_addr | ~mask;
}

BOOLEAN
PacketGetNetInfoEx(PCHAR AdapterName, npf_if_addr *buffer, PLONG NEntries)
{
    const ULONG flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER |
                        GAA_FLAG_SKIP_FRIENDLY_NAME | GAA_FLAG_INCLUDE_ALL_INTERFACES;
    IP_ADAPTER_ADDRESSES *all = NULL, *adapter;
    IP_ADAPTER_UNICAST_ADDRESS *address;
    char name[ADAPTER_NAME_LENGTH];
    BOOLEAN found = FALSE;
    LONG room, count = 0;
    ULONG size = 32768;
    DWORD error;
    NET_LUID luid;
    GUID guid;
    int attempt;

    if (AdapterName == NULL || buffer == NULL || NEntries == NULL || *NEntries < 0) {
        SetLastError(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    room = *NEntries;
    *NEntries = 0;
    if (fp_name_copy(AdapterName, name, sizeof(name)) != 0 || fp_name_to_guid(name, (uint8_t *)&guid) != 0) {
        SetLastError(ERROR_BAD_UNIT);
        return FALSE;
    }
    if (fp_guid_is_loopback((const uint8_t *)&guid)) {
        /* The GUID is ours; the interface with the addresses is the system's. */
        luid.Value = 0;
        luid.Info.IfType = IF_TYPE_SOFTWARE_LOOPBACK;
    } else if (ConvertInterfaceGuidToLuid(&guid, &luid) != NO_ERROR) {
        SetLastError(ERROR_BAD_UNIT);
        return FALSE;
    }

    /* The size needed can grow between two calls. */
    error = ERROR_BUFFER_OVERFLOW;
    for (attempt = 0; attempt < 5 && error == ERROR_BUFFER_OVERFLOW; attempt++) {
        if (all != NULL)
            HeapFree(GetProcessHeap(), 0, all);
        all = (IP_ADAPTER_ADDRESSES *)HeapAlloc(GetProcessHeap(), 0, size);
        if (all == NULL) {
            SetLastError(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        error = GetAdaptersAddresses(AF_UNSPEC, flags, NULL, all, &size);
    }
    if (error != NO_ERROR && error != ERROR_NO_DATA) {
        HeapFree(GetProcessHeap(), 0, all);
        SetLastError(error);
        return FALSE;
    }

    for (adapter = (error == NO_ERROR) ? all : NULL; adapter != NULL; adapter = adapter->Next) {
        if (adapter->Luid.Value != luid.Value)
            continue;
        found = TRUE;
        for (address = adapter->FirstUnicastAddress; address != NULL && count < room; address = address->Next)
            fill_address(&buffer[count++], address);
        break;
    }
    HeapFree(GetProcessHeap(), 0, all);
    if (!found) {
        /* An adapter without TCP/IP. */
        SetLastError(ERROR_NOT_FOUND);
        return FALSE;
    }
    *NEntries = count;
    return TRUE;
}

/* Returns data for an OID query if the caller's buffer is large enough. */
static BOOLEAN
oid_reply(PPACKET_OID_DATA oid, const void *data, ULONG length)
{
    if (oid->Length < length) {
        SetLastError(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    memcpy(oid->Data, data, length);
    oid->Length = length;
    return TRUE;
}

BOOLEAN
fp_oid_query(const fp_adapter_info *info, PPACKET_OID_DATA oid)
{
    NDIS_LINK_STATE state;
    MIB_IF_ROW2 row;
    ULONG value;

    if (!get_if_row(info->luid, &row))
        return FALSE;

    switch (oid->Oid) {
    case OID_GEN_HARDWARE_STATUS:
        value = (row.OperStatus == IfOperStatusNotPresent) ? (ULONG)NdisHardwareStatusNotReady
                                                           : (ULONG)NdisHardwareStatusReady;
        return oid_reply(oid, &value, sizeof(value));

    case OID_GEN_MEDIA_SUPPORTED:
    case OID_GEN_MEDIA_IN_USE:
        value = (ULONG)info->medium;
        return oid_reply(oid, &value, sizeof(value));

    case OID_GEN_PHYSICAL_MEDIUM:
    case OID_GEN_PHYSICAL_MEDIUM_EX:
        value = (ULONG)row.PhysicalMediumType;
        return oid_reply(oid, &value, sizeof(value));

    case OID_GEN_MAXIMUM_TOTAL_SIZE:
        if (info->medium != FP_MEDIUM_NULL)
            break;
        value = 65550;
        return oid_reply(oid, &value, sizeof(value));

    case OID_GEN_LINK_SPEED:
        /* In units of 100 bit/s. */
        if (row.ReceiveLinkSpeed == (ULONG64)-1)
            value = 0;
        else if (row.ReceiveLinkSpeed / 100 > 0xffffffffu)
            value = 0xffffffffu;
        else
            value = (ULONG)(row.ReceiveLinkSpeed / 100);
        return oid_reply(oid, &value, sizeof(value));

    case OID_GEN_MEDIA_CONNECT_STATUS:
        value = (row.MediaConnectState == MediaConnectStateDisconnected) ? (ULONG)NdisMediaStateDisconnected
                                                                         : (ULONG)NdisMediaStateConnected;
        return oid_reply(oid, &value, sizeof(value));

    case OID_GEN_LINK_STATE:
        memset(&state, 0, sizeof(state));
        state.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
        state.Header.Revision = NDIS_LINK_STATE_REVISION_1;
        state.Header.Size = NDIS_SIZEOF_LINK_STATE_REVISION_1;
        state.MediaConnectState = row.MediaConnectState;
        state.MediaDuplexState = MediaDuplexStateUnknown;
        state.XmitLinkSpeed = row.TransmitLinkSpeed;
        state.RcvLinkSpeed = row.ReceiveLinkSpeed;
        state.PauseFunctions = NdisPauseFunctionsUnknown;
        return oid_reply(oid, &state, sizeof(state));

    case OID_802_3_CURRENT_ADDRESS:
    case OID_802_3_PERMANENT_ADDRESS:
        if (info->medium != (int32_t)NdisMedium802_3 || row.PhysicalAddressLength != 6)
            break;
        return oid_reply(oid,
                         (oid->Oid == OID_802_3_CURRENT_ADDRESS) ? row.PhysicalAddress
                                                                 : row.PermanentPhysicalAddress,
                         6);

    default:
        break;
    }
    SetLastError(ERROR_NOT_SUPPORTED);
    return FALSE;
}
