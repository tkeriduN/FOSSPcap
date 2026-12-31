/*
 * Copyright (c) 1999 - 2005 NetGroup, Politecnico di Torino (Italy)
 * Copyright (c) 2005 - 2007 CACE Technologies, Davis (California)
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 * notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 * notice, this list of conditions and the following disclaimer in the
 * documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the Politecnico di Torino, CACE Technologies
 * nor the names of its contributors may be used to endorse or promote
 * products derived from this software without specific prior written
 * permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
 * A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
 * OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
 * SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
 * LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
 * OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * Packet.dll interface of FOSSPcap.
 *
 * This header is derived from Packet32.h of WinPcap 4.1 (notice above), whose
 * structure layouts and function signatures are the binary interface that
 * existing applications are built against. FOSSPcap changes:
 *   - removed the Win9x, DAG, NPFIM and NetMon specifics;
 *   - added the declarations after "FOSSPcap additions" below, whose
 *     signatures follow the way libpcap's pcap-npf.c calls them.
 * Modifications Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap
 * contributors, under the same licence.
 */
#ifndef __PACKET32
#define __PACKET32

/* libpcap includes this header before any Windows header, so it must stand alone. */
#include <winsock2.h>
#include <windows.h>

/*
 * Tells libpcap that the monitor-mode functions below exist and that the
 * WinPcap kernel dump mode (PacketSetDumpName() and friends) must not be used.
 */
#define HAVE_NPCAP_PACKET_API

#if !defined(AIRPCAP_HANDLE__EAE405F5_0171_9592_B3C2_C19EC426AD34__DEFINED_)
#define AIRPCAP_HANDLE__EAE405F5_0171_9592_B3C2_C19EC426AD34__DEFINED_
typedef struct _AirpcapHandle *PAirpcapHandle;
#endif

/* Working modes, for PacketSetMode(). */
#define PACKET_MODE_CAPT 0x0  /* capture mode */
#define PACKET_MODE_STAT 0x1  /* statistical mode */
#define PACKET_MODE_MON  0x2  /* monitoring mode */
#define PACKET_MODE_DUMP 0x10 /* dump mode (not supported by FOSSPcap) */
#define PACKET_MODE_STAT_DUMP (PACKET_MODE_DUMP | PACKET_MODE_STAT)

/* Records in a capture buffer are aligned to this boundary. */
#define Packet_ALIGNMENT sizeof(int)
#define Packet_WORDALIGN(x) (((x) + (Packet_ALIGNMENT - 1)) & ~(Packet_ALIGNMENT - 1))

/* Link types with no NDIS_MEDIUM equivalent, returned by PacketGetNetType(). */
#define NdisMediumNull       -1
#define NdisMediumCHDLC      -2
#define NdisMediumPPPSerial  -3
#define NdisMediumBare80211  -4
#define NdisMediumRadio80211 -5
#define NdisMediumPpi        -6

/* Loopback behaviour, for PacketSetLoopbackBehavior(). */
#define NPF_DISABLE_LOOPBACK 1 /* do not capture packets sent through this handle */
#define NPF_ENABLE_LOOPBACK  2 /* capture packets sent through this handle */

/* Type and speed of an adapter, returned by PacketGetNetType(). */
typedef struct NetType
{
	UINT LinkType;       /* NDIS_MEDIUM value or one of the NdisMedium* above */
	ULONGLONG LinkSpeed; /* bits per second */
} NetType;

/* Definitions shared with libpcap; skipped when <pcap/bpf.h> came first. */
#ifndef BPF_MAJOR_VERSION

#ifndef lib_pcap_bpf_h /* newer versions of <pcap/bpf.h> define only these two */

struct bpf_program
{
	UINT bf_len;                /* number of instructions */
	struct bpf_insn *bf_insns;  /* first instruction */
};

struct bpf_insn
{
	USHORT code; /* instruction type and addressing mode */
	UCHAR jt;    /* jump if true */
	UCHAR jf;    /* jump if false */
	int k;       /* generic operand */
};

#endif /* lib_pcap_bpf_h */

struct bpf_stat
{
	UINT bs_recv;   /* packets seen on the adapter since the capture began */
	UINT bs_drop;   /* packets dropped because the kernel buffer was full */
	UINT ps_ifdrop; /* packets dropped by the interface (not supported) */
	UINT bs_capt;   /* packets that passed the filter and were buffered */
};

/* Header in front of every packet in a buffer from PacketReceivePacket(). */
struct bpf_hdr
{
	struct timeval bh_tstamp; /* time stamp */
	UINT bh_caplen;           /* length of the captured portion */
	UINT bh_datalen;          /* original length of the packet */
	USHORT bh_hdrlen;         /* length of this header including padding */
};

/* Header in front of every packet in a buffer for PacketSendPackets(). */
struct dump_bpf_hdr
{
	struct timeval ts; /* time stamp */
	UINT caplen;       /* length of the captured portion */
	UINT len;          /* original length of the packet */
};

#endif /* BPF_MAJOR_VERSION */

struct bpf_stat;

#define DOSNAMEPREFIX        TEXT("Packet_")
#define MAX_LINK_NAME_LENGTH 64
#define NMAX_PACKET          65535

/* One address of an adapter, returned by PacketGetNetInfoEx(). */
typedef struct npf_if_addr
{
	struct sockaddr_storage IPAddress;
	struct sockaddr_storage SubnetMask;
	struct sockaddr_storage Broadcast;
} npf_if_addr;

#define ADAPTER_NAME_LENGTH   256 + 12
#define ADAPTER_DESC_LENGTH   128
#define MAX_MAC_ADDR_LENGTH   8
#define MAX_NETWORK_ADDRESSES 16

typedef struct WAN_ADAPTER_INT WAN_ADAPTER;
typedef WAN_ADAPTER *PWAN_ADAPTER;

#define INFO_FLAG_NDIS_ADAPTER    0
#define INFO_FLAG_NDISWAN_ADAPTER 1
#define INFO_FLAG_DAG_CARD        2
#define INFO_FLAG_DAG_FILE        6
#define INFO_FLAG_DONT_EXPORT     8
#define INFO_FLAG_AIRPCAP_CARD    16
#define INFO_FLAG_NPFIM_DEVICE    32

/*
 * An open adapter. Applications should treat this as opaque, but the layout is
 * kept identical to WinPcap's because the structure is public.
 */
typedef struct _ADAPTER
{
	HANDLE hFile;                            /* handle to the driver */
	CHAR SymbolicLink[MAX_LINK_NAME_LENGTH]; /* device path that was opened */
	int NumWrites;                           /* repeat count for PacketSendPacket() */
	HANDLE ReadEvent;                        /* signalled when data can be read */
	UINT ReadTimeOut;                        /* read timeout in milliseconds */
	CHAR Name[ADAPTER_NAME_LENGTH];
	PWAN_ADAPTER pWanAdapter;                /* unused, always NULL */
	UINT Flags;                              /* INFO_FLAG_* */
} ADAPTER, *LPADAPTER;

/* A buffer for PacketReceivePacket() and PacketSendPacket(). */
typedef struct _PACKET
{
	HANDLE hEvent;         /* deprecated, kept for layout compatibility */
	OVERLAPPED OverLapped; /* deprecated, kept for layout compatibility */
	PVOID Buffer;          /* packet data */
	UINT Length;           /* length of Buffer */
	DWORD ulBytesReceived; /* bytes stored by the last PacketReceivePacket() */
	BOOLEAN bIoComplete;   /* deprecated, kept for layout compatibility */
} PACKET, *LPPACKET;

/* An OID request, for PacketRequest(). */
struct _PACKET_OID_DATA
{
	ULONG Oid;     /* OID code, see ntddndis.h */
	ULONG Length;  /* length of Data */
	UCHAR Data[1]; /* variable-length data */
};
typedef struct _PACKET_OID_DATA PACKET_OID_DATA, *PPACKET_OID_DATA;

#ifdef __cplusplus
extern "C" {
#endif

/* Functions inherited from the WinPcap interface. */

PCHAR PacketGetVersion(void);
PCHAR PacketGetDriverVersion(void);
BOOLEAN PacketSetMinToCopy(LPADAPTER AdapterObject, int nbytes);
BOOLEAN PacketSetNumWrites(LPADAPTER AdapterObject, int nwrites);
BOOLEAN PacketSetMode(LPADAPTER AdapterObject, int mode);
BOOLEAN PacketSetReadTimeout(LPADAPTER AdapterObject, int timeout);
BOOLEAN PacketSetBpf(LPADAPTER AdapterObject, struct bpf_program *fp);
BOOLEAN PacketSetLoopbackBehavior(LPADAPTER AdapterObject, UINT LoopbackBehavior);
INT PacketSetSnapLen(LPADAPTER AdapterObject, int snaplen);
BOOLEAN PacketGetStats(LPADAPTER AdapterObject, struct bpf_stat *s);
BOOLEAN PacketGetStatsEx(LPADAPTER AdapterObject, struct bpf_stat *s);
BOOLEAN PacketSetBuff(LPADAPTER AdapterObject, int dim);
BOOLEAN PacketGetNetType(LPADAPTER AdapterObject, NetType *type);
LPADAPTER PacketOpenAdapter(PCHAR AdapterName);
BOOLEAN PacketSendPacket(LPADAPTER AdapterObject, LPPACKET pPacket, BOOLEAN Sync);
INT PacketSendPackets(LPADAPTER AdapterObject, PVOID PacketBuff, ULONG Size, BOOLEAN Sync);
LPPACKET PacketAllocatePacket(void);
VOID PacketInitPacket(LPPACKET lpPacket, PVOID Buffer, UINT Length);
VOID PacketFreePacket(LPPACKET lpPacket);
BOOLEAN PacketReceivePacket(LPADAPTER AdapterObject, LPPACKET lpPacket, BOOLEAN Sync);
BOOLEAN PacketSetHwFilter(LPADAPTER AdapterObject, ULONG Filter);
BOOLEAN PacketGetAdapterNames(PCHAR pStr, PULONG BufferSize);
BOOLEAN PacketGetNetInfoEx(PCHAR AdapterName, npf_if_addr *buffer, PLONG NEntries);
BOOLEAN PacketRequest(LPADAPTER AdapterObject, BOOLEAN Set, PPACKET_OID_DATA OidData);
HANDLE PacketGetReadEvent(LPADAPTER AdapterObject);
BOOLEAN PacketSetDumpName(LPADAPTER AdapterObject, void *name, int len);
BOOLEAN PacketSetDumpLimits(LPADAPTER AdapterObject, UINT maxfilesize, UINT maxnpacks);
BOOLEAN PacketIsDumpEnded(LPADAPTER AdapterObject, BOOLEAN sync);
BOOL PacketStopDriver(void);
VOID PacketCloseAdapter(LPADAPTER lpAdapter);
BOOLEAN PacketStartOem(PCHAR errorString, UINT errorStringLength);
BOOLEAN PacketStartOemEx(PCHAR errorString, UINT errorStringLength, ULONG flags);
PAirpcapHandle PacketGetAirPcapHandle(LPADAPTER AdapterObject);

#define PACKET_START_OEM_NO_NETMON 0x00000001

/* FOSSPcap additions. */

/* TRUE if AdapterName names the loopback capture adapter. */
BOOLEAN PacketIsLoopbackAdapter(PCHAR AdapterName);

/*
 * 802.11 monitor mode. Each returns 1 for yes/success, 0 for no/failure and
 * a negative value on error. Not supported yet: they report "no".
 */
int PacketIsMonitorModeSupported(PCHAR AdapterName);
int PacketSetMonitorMode(PCHAR AdapterName, int mode);
int PacketGetMonitorMode(PCHAR AdapterName);

#ifdef __cplusplus
}
#endif

#endif /* __PACKET32 */
