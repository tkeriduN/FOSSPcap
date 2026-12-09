/*
 * Packet.dll - milestone 0 stub.
 *
 * Every function of the Packet.dll interface exists and fails cleanly, and no
 * adapters are reported. This is enough to link wpcap.dll and to check the
 * exported interface in CI; the real implementation arrives with the capture
 * path of the driver.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <winsock2.h>
#include <windows.h>

#include "Packet32.h"
#include "version.h"

static char g_version[] = WINPCAP_VER_STRING;
static char g_driver_version[] = "";

static BOOLEAN
not_implemented(void)
{
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return FALSE;
}

PCHAR
PacketGetVersion(void)
{
	return g_version;
}

PCHAR
PacketGetDriverVersion(void)
{
	return g_driver_version;
}

BOOLEAN
PacketGetAdapterNames(PCHAR pStr, PULONG BufferSize)
{
	UNREFERENCED_PARAMETER(pStr);

	/*
	 * Callers first ask for the required size. Size 0 together with
	 * ERROR_INSUFFICIENT_BUFFER is how "no adapters" is reported.
	 */
	if (BufferSize != NULL)
		*BufferSize = 0;
	SetLastError(ERROR_INSUFFICIENT_BUFFER);
	return FALSE;
}

LPADAPTER
PacketOpenAdapter(PCHAR AdapterName)
{
	UNREFERENCED_PARAMETER(AdapterName);
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return NULL;
}

VOID
PacketCloseAdapter(LPADAPTER lpAdapter)
{
	UNREFERENCED_PARAMETER(lpAdapter);
}

LPPACKET
PacketAllocatePacket(void)
{
	LPPACKET packet;

	packet = (LPPACKET)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(PACKET));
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

BOOLEAN
PacketSetMinToCopy(LPADAPTER AdapterObject, int nbytes)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(nbytes);
	return not_implemented();
}

BOOLEAN
PacketSetNumWrites(LPADAPTER AdapterObject, int nwrites)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(nwrites);
	return not_implemented();
}

BOOLEAN
PacketSetMode(LPADAPTER AdapterObject, int mode)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(mode);
	return not_implemented();
}

BOOLEAN
PacketSetReadTimeout(LPADAPTER AdapterObject, int timeout)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(timeout);
	return not_implemented();
}

BOOLEAN
PacketSetBpf(LPADAPTER AdapterObject, struct bpf_program *fp)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(fp);
	return not_implemented();
}

BOOLEAN
PacketSetLoopbackBehavior(LPADAPTER AdapterObject, UINT LoopbackBehavior)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(LoopbackBehavior);
	return not_implemented();
}

INT
PacketSetSnapLen(LPADAPTER AdapterObject, int snaplen)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(snaplen);
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return 0;
}

BOOLEAN
PacketGetStats(LPADAPTER AdapterObject, struct bpf_stat *s)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(s);
	return not_implemented();
}

BOOLEAN
PacketGetStatsEx(LPADAPTER AdapterObject, struct bpf_stat *s)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(s);
	return not_implemented();
}

BOOLEAN
PacketSetBuff(LPADAPTER AdapterObject, int dim)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(dim);
	return not_implemented();
}

BOOLEAN
PacketGetNetType(LPADAPTER AdapterObject, NetType *type)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(type);
	return not_implemented();
}

BOOLEAN
PacketSendPacket(LPADAPTER AdapterObject, LPPACKET pPacket, BOOLEAN Sync)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(pPacket);
	UNREFERENCED_PARAMETER(Sync);
	return not_implemented();
}

INT
PacketSendPackets(LPADAPTER AdapterObject, PVOID PacketBuff, ULONG Size, BOOLEAN Sync)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(PacketBuff);
	UNREFERENCED_PARAMETER(Size);
	UNREFERENCED_PARAMETER(Sync);
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return 0;
}

BOOLEAN
PacketReceivePacket(LPADAPTER AdapterObject, LPPACKET lpPacket, BOOLEAN Sync)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(lpPacket);
	UNREFERENCED_PARAMETER(Sync);
	return not_implemented();
}

BOOLEAN
PacketSetHwFilter(LPADAPTER AdapterObject, ULONG Filter)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(Filter);
	return not_implemented();
}

BOOLEAN
PacketGetNetInfoEx(PCHAR AdapterName, npf_if_addr *buffer, PLONG NEntries)
{
	UNREFERENCED_PARAMETER(AdapterName);
	UNREFERENCED_PARAMETER(buffer);
	if (NEntries != NULL)
		*NEntries = 0;
	return not_implemented();
}

BOOLEAN
PacketRequest(LPADAPTER AdapterObject, BOOLEAN Set, PPACKET_OID_DATA OidData)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(Set);
	UNREFERENCED_PARAMETER(OidData);
	return not_implemented();
}

HANDLE
PacketGetReadEvent(LPADAPTER AdapterObject)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	SetLastError(ERROR_CALL_NOT_IMPLEMENTED);
	return NULL;
}

/* WinPcap's kernel dump mode is not supported. */

BOOLEAN
PacketSetDumpName(LPADAPTER AdapterObject, void *name, int len)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(name);
	UNREFERENCED_PARAMETER(len);
	SetLastError(ERROR_NOT_SUPPORTED);
	return FALSE;
}

BOOLEAN
PacketSetDumpLimits(LPADAPTER AdapterObject, UINT maxfilesize, UINT maxnpacks)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(maxfilesize);
	UNREFERENCED_PARAMETER(maxnpacks);
	SetLastError(ERROR_NOT_SUPPORTED);
	return FALSE;
}

BOOLEAN
PacketIsDumpEnded(LPADAPTER AdapterObject, BOOLEAN sync)
{
	UNREFERENCED_PARAMETER(AdapterObject);
	UNREFERENCED_PARAMETER(sync);
	SetLastError(ERROR_NOT_SUPPORTED);
	return FALSE;
}

BOOL
PacketStopDriver(void)
{
	SetLastError(ERROR_NOT_SUPPORTED);
	return FALSE;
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

BOOLEAN
PacketIsLoopbackAdapter(PCHAR AdapterName)
{
	UNREFERENCED_PARAMETER(AdapterName);
	return FALSE;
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
