/*
 * End-to-end test of an installed driver, through wpcap.dll.
 *
 *   fptest <host> <port>                 run the tests
 *   fptest --until-removed <host> <port> capture and send until the adapter goes away
 *
 * The tests open TCP connections to <host>:<port> and check that the handshake
 * is captured on the adapter that leads there. They also send an ARP request to
 * the next hop, and frames with an experimental EtherType to an invented address.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <winioctl.h>
#include <ntddndis.h>

#include <pcap/pcap.h>

#include "Packet32.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct sockaddr_in g_target;
static struct in_addr g_local;
static char g_device[256];
static int g_failures;
static int g_promiscuous; /* for open_capture() */

static void
check(int ok, const char *what)
{
    printf("%s  %s\n", ok ? "PASS" : "FAIL", what);
    fflush(stdout);
    if (!ok)
        g_failures++;
}

static void
die(const char *what, const char *why)
{
    printf("FAIL  %s: %s\n", what, why);
    exit(1);
}

/* ---- Finding the adapter ---- */

/* Resolves the host and asks the system which local address leads to it. */
static void
resolve(const char *host, const char *port)
{
    struct addrinfo hints, *result;
    char text[INET_ADDRSTRLEN];
    struct sockaddr_in local;
    int len = sizeof(local);
    SOCKET s;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port, &hints, &result) != 0)
        die("resolve", host);
    memcpy(&g_target, result->ai_addr, sizeof(g_target));
    freeaddrinfo(result);
    printf("      target %s\n", inet_ntop(AF_INET, &g_target.sin_addr, text, sizeof(text)));

    s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s == INVALID_SOCKET || connect(s, (struct sockaddr *)&g_target, sizeof(g_target)) != 0 ||
        getsockname(s, (struct sockaddr *)&local, &len) != 0)
        die("route", host);
    closesocket(s);
    g_local = local.sin_addr;
}

static void
find_device(void)
{
    char errbuf[PCAP_ERRBUF_SIZE], text[INET6_ADDRSTRLEN];
    pcap_if_t *all, *dev;
    pcap_addr_t *addr;
    int count = 0;

    if (pcap_findalldevs(&all, errbuf) != 0)
        die("pcap_findalldevs", errbuf);
    for (dev = all; dev != NULL; dev = dev->next) {
        count++;
        printf("      %s\n        %s, flags 0x%x\n", dev->name,
               (dev->description != NULL) ? dev->description : "(no description)", dev->flags);
        for (addr = dev->addresses; addr != NULL; addr = addr->next) {
            if (addr->addr == NULL)
                continue;
            if (addr->addr->sa_family == AF_INET) {
                const struct sockaddr_in *in = (const struct sockaddr_in *)addr->addr;

                printf("        %s\n", inet_ntop(AF_INET, &in->sin_addr, text, sizeof(text)));
                if (in->sin_addr.s_addr == g_local.s_addr)
                    strcpy_s(g_device, sizeof(g_device), dev->name);
            } else if (addr->addr->sa_family == AF_INET6) {
                const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)addr->addr;

                printf("        %s\n", inet_ntop(AF_INET6, &in6->sin6_addr, text, sizeof(text)));
            }
        }
    }
    pcap_freealldevs(all);
    check(count > 0, "adapters are listed");
    check(g_device[0] != '\0', "the adapter with the local address is listed");
    if (g_device[0] == '\0')
        exit(1);
    printf("      using %s\n", g_device);
}

/* ---- Captures ---- */

static pcap_t *
open_capture(const char *filter, int timeout, int immediate)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program program;
    pcap_t *p;
    int rc;

    p = pcap_create(g_device, errbuf);
    if (p == NULL)
        die("pcap_create", errbuf);
    pcap_set_snaplen(p, 65535);
    pcap_set_timeout(p, timeout);
    pcap_set_immediate_mode(p, immediate);
    pcap_set_promisc(p, g_promiscuous);
    rc = pcap_activate(p);
    if (rc < 0)
        die("pcap_activate", (rc == PCAP_ERROR) ? pcap_geterr(p) : pcap_statustostr(rc));
    if (filter != NULL) {
        if (pcap_compile(p, &program, filter, 1, PCAP_NETMASK_UNKNOWN) != 0)
            die(filter, pcap_geterr(p));
        if (pcap_setfilter(p, &program) != 0)
            die(filter, pcap_geterr(p));
        pcap_freecode(&program);
    }
    return p;
}

/* What tells a packet captured twice from one that was sent twice. */
typedef struct packet_id {
    struct timeval time;
    char           kind;
    unsigned       ip_id, ttl, ip_checksum, length;
    u_int          seq, ack;
} packet_id;

#define MAX_IDS 8

typedef struct seen {
    u_short port; /* of the local end, host byte order */
    int     syn;
    int     synack;
    int     count; /* of ids, which may be more than MAX_IDS */
    int     total;
    packet_id ids[MAX_IDS];
} seen;

static unsigned
get16(const u_char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

static void
remember(seen *s, char kind, const struct pcap_pkthdr *h, const u_char *ip, const u_char *tcp)
{
    int n = s->count++;
    packet_id *id;

    if (n >= MAX_IDS)
        return;
    id = &s->ids[n];
    id->time = h->ts;
    id->kind = kind;
    id->ip_id = get16(ip + 4);
    id->ttl = ip[8];
    id->ip_checksum = get16(ip + 10);
    id->length = h->len;
    id->seq = (get16(tcp + 4) << 16) | get16(tcp + 6);
    id->ack = (get16(tcp + 8) << 16) | get16(tcp + 10);
}

static void
print_ids(const seen *s)
{
    const packet_id *id;
    int i;

    for (i = 0; i < s->count && i < MAX_IDS; i++) {
        id = &s->ids[i];
        printf("        %ld.%06ld %s id 0x%04x ttl %u sum 0x%04x len %u seq %u ack %u\n",
               (long)id->time.tv_sec, (long)id->time.tv_usec, (id->kind == 'S') ? "SYN    " : (id->kind == 'A') ? "SYN-ACK" : "FIN    ",
               id->ip_id, id->ttl, id->ip_checksum, id->length, id->seq, id->ack);
    }
}

/*
 * Whether a packet was captured twice. Being sent or received twice looks the
 * same, except that TCP waits much longer than this before it repeats itself.
 */
#define DUPLICATE_US 100000

static int
has_duplicate(const seen *s, char kind)
{
    int n = min(s->count, MAX_IDS), i, j;

    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            const packet_id *a = &s->ids[i], *b = &s->ids[j];
            long long us = ((long long)b->time.tv_sec - a->time.tv_sec) * 1000000 + b->time.tv_usec - a->time.tv_usec;

            if (a->kind == kind && b->kind == kind && a->seq == b->seq && a->ack == b->ack && us < DUPLICATE_US)
                return 1;
        }
    }
    return 0;
}

static void
on_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
    seen *s = (seen *)user;
    const u_char *ip = data + 14, *tcp;
    unsigned ip_len;

    s->total++;
    if (h->caplen < 14 + 20 || get16(data + 12) != 0x0800 || ip[9] != IPPROTO_TCP)
        return;
    ip_len = (ip[0] & 15u) * 4;
    if (h->caplen < 14 + ip_len + 20)
        return;
    tcp = ip + ip_len;
    if ((tcp[13] & 0x12) == 0x02 && get16(tcp) == s->port) {
        remember(s, 'S', h, ip, tcp);
        s->syn++;
    }
    if ((tcp[13] & 0x12) == 0x12 && get16(tcp + 2) == s->port) {
        remember(s, 'A', h, ip, tcp);
        s->synack++;
    }
    if ((tcp[13] & 0x01) != 0 && get16(tcp + 2) == s->port)
        remember(s, 'F', h, ip, tcp); /* the end of the connection, from the target */
}

/* A socket with a local port, so that a filter can be set before connecting. */
static SOCKET
bound_socket(u_short *port)
{
    struct sockaddr_in local;
    int len = sizeof(local);
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);

    memset(&local, 0, sizeof(local));
    local.sin_family = AF_INET;
    local.sin_addr = g_local;
    if (s == INVALID_SOCKET || bind(s, (struct sockaddr *)&local, sizeof(local)) != 0 ||
        getsockname(s, (struct sockaddr *)&local, &len) != 0)
        die("socket", "cannot bind");
    *port = ntohs(local.sin_port);
    return s;
}

static void
connect_and_close(SOCKET s)
{
    if (connect(s, (struct sockaddr *)&g_target, sizeof(g_target)) != 0)
        die("connect", "no connection to the target");
    closesocket(s);
}

/* ---- Tests ---- */

#define CAPTURES 4

/*
 * Four captures of the same handshake at the same time. Each must have its own
 * filter, and must see each packet once.
 *
 * Some networks now and then deliver a SYN-ACK twice, even back to back. The
 * driver is to blame if everything that is received comes twice.
 */
static void
test_handshake(void)
{
    static const char *const names[CAPTURES] = {
        "kernel filter", "filter for something else", "filter the kernel rejects", "no filter",
    };
    char filters[CAPTURES][128], text[160];
    seen result[CAPTURES];
    pcap_t *p[CAPTURES];
    struct pcap_stat stats;
    ULONGLONG end;
    SOCKET s;
    int i, ok = 1, twice = 0;

    memset(result, 0, sizeof(result));
    s = bound_socket(&result[0].port);
    sprintf_s(filters[0], sizeof(filters[0]), "tcp port %u", result[0].port);
    sprintf_s(filters[1], sizeof(filters[1]), "ether proto 0x1234");
    /* Loops, which the driver's validator does not allow. */
    sprintf_s(filters[2], sizeof(filters[2]), "ip protochain 6 and tcp port %u", result[0].port);
    for (i = 0; i < CAPTURES; i++) {
        result[i].port = result[0].port;
        p[i] = open_capture((i == 3) ? NULL : filters[i], 200, 0);
    }
    connect_and_close(s);

    end = GetTickCount64() + 3000;
    while (GetTickCount64() < end) {
        for (i = 0; i < CAPTURES; i++) {
            if (pcap_dispatch(p[i], -1, on_packet, (u_char *)&result[i]) < 0)
                die("pcap_dispatch", pcap_geterr(p[i]));
        }
    }

    for (i = 0; i < CAPTURES; i++) {
        printf("      %-26s SYN %d, SYN-ACK %d, packets %d\n", names[i], result[i].syn,
               result[i].synack, result[i].total);
        if (i == 1)
            ok = ok && result[i].total == 0;
        else
            ok = ok && result[i].syn >= 1 && result[i].synack >= 1 && !has_duplicate(&result[i], 'S');
        twice = twice || (has_duplicate(&result[i], 'A') && has_duplicate(&result[i], 'F'));
    }
    print_ids(&result[0]);
    check(pcap_datalink(p[3]) == DLT_EN10MB, "the link type is Ethernet");
    check(pcap_stats(p[3], &stats) == 0 && stats.ps_recv >= (u_int)result[3].total,
          "statistics cover the packets delivered");
    printf("      received %u, dropped %u\n", stats.ps_recv, stats.ps_drop);
    for (i = 0; i < CAPTURES; i++)
        pcap_close(p[i]);
    sprintf_s(text, sizeof(text), "a TCP handshake is captured by each of %d captures, the SYN once", CAPTURES);
    check(ok, text);
    check(!twice, "received packets are captured once");
}

static void
test_timeout(void)
{
    seen result = {0};
    pcap_t *p = open_capture("ether proto 0x1234", 500, 0);
    ULONGLONG start = GetTickCount64(), elapsed;
    int rc = pcap_dispatch(p, -1, on_packet, (u_char *)&result);

    elapsed = GetTickCount64() - start;
    printf("      returned %d after %llu ms\n", rc, elapsed);
    check(rc == 0 && elapsed >= 300 && elapsed < 3000, "a read without traffic ends at the time-out");
    pcap_close(p);
}

/* Waiting for the event oneself, as Nmap does. */
static void
test_event(void)
{
    char filter[64];
    seen result = {0};
    pcap_t *p;
    SOCKET s = bound_socket(&result.port);
    DWORD first, second;
    int rc;

    sprintf_s(filter, sizeof(filter), "tcp port %u", result.port);
    p = open_capture(filter, 1, 1);
    connect_and_close(s);
    first = WaitForSingleObject(pcap_getevent(p), 5000);
    second = WaitForSingleObject(pcap_getevent(p), 0);
    rc = pcap_dispatch(p, -1, on_packet, (u_char *)&result);
    check(first == WAIT_OBJECT_0 && second == WAIT_OBJECT_0 && rc > 0,
          "the event is signaled until the packets have been read");
    pcap_close(p);
}

static DWORD WINAPI
loop_thread(void *param)
{
    seen result = {0};

    return (DWORD)pcap_loop((pcap_t *)param, -1, on_packet, (u_char *)&result);
}

static void
test_breakloop(void)
{
    pcap_t *p = open_capture("ether proto 0x1234", 0, 0); /* no time limit */
    HANDLE thread = CreateThread(NULL, 0, loop_thread, p, 0, NULL);
    DWORD rc = 0, waited;

    if (thread == NULL)
        die("CreateThread", "failed");
    check(WaitForSingleObject(thread, 1000) == WAIT_TIMEOUT, "a read without time limit waits");
    pcap_breakloop(p);
    waited = WaitForSingleObject(thread, 2000);
    GetExitCodeThread(thread, &rc);
    check(waited == WAIT_OBJECT_0 && (int)rc == PCAP_ERROR_BREAK, "pcap_breakloop ends a waiting read");
    if (waited != WAIT_OBJECT_0)
        exit(1); /* the handle is still in use */
    CloseHandle(thread);
    pcap_close(p);
}

/* Whether the adapter accepts promiscuous mode, which libpcap does not tell. */
static int
is_promiscuous_supported(void)
{
    HMODULE dll = GetModuleHandleW(L"Packet.dll");
    LPADAPTER(*open_adapter)(PCHAR);
    VOID(*close_adapter)(LPADAPTER);
    BOOLEAN(*set_filter)(LPADAPTER, ULONG);
    LPADAPTER adapter;
    int ok;

    if (dll == NULL)
        die("Packet.dll", "not loaded");
    *(FARPROC *)&open_adapter = GetProcAddress(dll, "PacketOpenAdapter");
    *(FARPROC *)&close_adapter = GetProcAddress(dll, "PacketCloseAdapter");
    *(FARPROC *)&set_filter = GetProcAddress(dll, "PacketSetHwFilter");
    adapter = open_adapter(g_device);
    if (adapter == NULL)
        die("PacketOpenAdapter", "failed");
    ok = set_filter(adapter, 0x20); /* NDIS_PACKET_TYPE_PROMISCUOUS */
    if (!ok)
        printf("      error %lu\n", GetLastError());
    ok = set_filter(adapter, 0x20) == ok && set_filter(adapter, 0x0b) && set_filter(adapter, 0x0b) && ok;
    close_adapter(adapter);
    return ok;
}

/* Asks Windows, not our driver, about the packet filter of the adapter. */
static int
is_adapter_promiscuous(const char *when)
{
    const char *guid = strchr(g_device, '{');
    ULONG oid = OID_GEN_CURRENT_PACKET_FILTER, filter = 0;
    char path[64];
    HANDLE device;
    DWORD n = 0;

    if (guid == NULL)
        die(g_device, "no GUID");
    snprintf(path, sizeof(path), "\\\\.\\%s", guid);
    device = CreateFileA(path, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (device == INVALID_HANDLE_VALUE ||
        !DeviceIoControl(device, IOCTL_NDIS_QUERY_GLOBAL_STATS, &oid, sizeof(oid), &filter, sizeof(filter), &n, NULL))
        printf("      no packet filter: error %lu\n", GetLastError());
    if (device != INVALID_HANDLE_VALUE)
        CloseHandle(device);
    printf("      %s: packet filter 0x%lx\n", when, filter);
    return (filter & NDIS_PACKET_TYPE_PROMISCUOUS) != 0;
}

/*
 * One connection; whether the SYN-ACK, or else everything received, comes twice.
 * Returns whether its end was seen, without which that cannot be told.
 */
static int
count_duplicates(int *synack, int *all)
{
    seen result = {0};
    char filter[64];
    ULONGLONG end;
    pcap_t *p;
    SOCKET s = bound_socket(&result.port);
    int i;

    sprintf_s(filter, sizeof(filter), "tcp port %u", result.port);
    p = open_capture(filter, 50, 1);
    connect_and_close(s);
    end = GetTickCount64() + 500;
    while (GetTickCount64() < end)
        pcap_dispatch(p, -1, on_packet, (u_char *)&result);
    pcap_close(p);
    *synack += has_duplicate(&result, 'A');
    *all += has_duplicate(&result, 'A') && has_duplicate(&result, 'F');
    for (i = 0; i < min(result.count, MAX_IDS); i++) {
        if (result.ids[i].kind == 'F')
            return 1;
    }
    return 0;
}

/* Tells duplicates that promiscuous mode causes from those of the network. */
static void
test_duplicates(void)
{
    enum { ROUNDS = 24 };
    int synack[2] = {0}, all[2] = {0}, ended = 0, i;

    for (i = 0; i < ROUNDS; i++) {
        g_promiscuous = ((i + 1) / 2) % 2; /* 0 1 1 0 0 1 1 0 ... */
        ended += count_duplicates(&synack[g_promiscuous], &all[g_promiscuous]);
    }
    g_promiscuous = 0;
    printf("      SYN-ACK twice: %d of %d normally, %d of %d in promiscuous mode; %d ends seen\n", synack[0],
           ROUNDS / 2, synack[1], ROUNDS / 2, ended);
    check(ended >= ROUNDS / 2 && all[0] == 0 && all[1] == 0, "in neither mode is everything received twice");
}

/*
 * Captures that overlap, so that the adapter goes in and out of the mode while
 * some are open. The network has to work all the time.
 */
static void
test_promiscuous(void)
{
    enum { ROUNDS = 20 };
    pcap_t *first, *second;
    u_short port;
    int before, during, i;

    before = is_adapter_promiscuous("before");
    check(is_promiscuous_supported(), "the adapter can be put in promiscuous mode and back");
    g_promiscuous = 1;
    first = open_capture(NULL, 100, 0);
    during = is_adapter_promiscuous("during a capture");
    pcap_close(first);
    if (during && !before)
        check(!is_adapter_promiscuous("after it"), "the adapter leaves promiscuous mode");
    else
        printf("SKIP  whether the adapter leaves promiscuous mode (Windows does not tell)\n");
    for (i = 0; i < ROUNDS; i++) {
        g_promiscuous = 1;
        first = open_capture(NULL, 100, 0);
        second = open_capture(NULL, 100, 0);
        pcap_close(first);
        if (i % 5 == 0)
            connect_and_close(bound_socket(&port));
        g_promiscuous = 0;
        first = open_capture(NULL, 100, 0);
        pcap_close(second);
        if (i % 5 == 0)
            connect_and_close(bound_socket(&port));
        pcap_close(first);
    }
    check(1, "the network works while promiscuous mode is turned on and off");

    test_duplicates();

    printf("      and now in promiscuous mode:\n");
    g_promiscuous = 1;
    test_handshake();
    g_promiscuous = 0;
}

static void
test_no_such_device(void)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    pcap_t *p = pcap_create("\\Device\\NPF_{00000000-1111-2222-3333-444444444444}", errbuf);
    int rc;

    if (p == NULL)
        die("pcap_create", errbuf);
    rc = pcap_activate(p);
    printf("      %s: %s\n", pcap_statustostr(rc), pcap_geterr(p));
    check(rc == PCAP_ERROR_NO_SUCH_DEVICE, "an unknown adapter is reported as such");
    pcap_close(p);
}

/* ---- Sending ---- */

/* What the test frames carry: an EtherType reserved for local experiments. */
#define TEST_TYPE   0x88b5u
#define TEST_FILTER "ether proto 0x88b5"

static MIB_IF_ROW2 g_row;
static struct in_addr g_next_hop;
static u_char g_next_hop_mac[6]; /* once test_arp() has found it */

/* The link-layer address, the MTU and the next hop towards the target. */
static void
find_route(void)
{
    MIB_IPFORWARD_ROW2 route;
    SOCKADDR_INET to, from;

    memset(&to, 0, sizeof(to));
    to.Ipv4 = g_target;
    if (GetBestRoute2(NULL, 0, NULL, &to, 0, &route, &from) != NO_ERROR)
        die("GetBestRoute2", "failed");
    memset(&g_row, 0, sizeof(g_row));
    g_row.InterfaceLuid = route.InterfaceLuid;
    if (GetIfEntry2(&g_row) != NO_ERROR || g_row.PhysicalAddressLength != 6)
        die("GetIfEntry2", "no Ethernet address");
    g_next_hop = route.NextHop.Ipv4.sin_addr;
    if (g_next_hop.s_addr == 0)
        g_next_hop = g_target.sin_addr;
}

/* To an invented address, so that no other computer cares. */
static void
test_frame(u_char *frame, u_int len, u_int number)
{
    static const u_char to[6] = {0x02, 0x46, 0x50, 0x00, 0x00, 0x01};
    u_int i;

    for (i = 0; i < len; i++)
        frame[i] = (u_char)(number + i);
    memcpy(frame, to, 6);
    memcpy(frame + 6, g_row.PhysicalAddress, 6);
    frame[12] = TEST_TYPE >> 8;
    frame[13] = TEST_TYPE & 0xff;
}

typedef struct frames {
    int            count;
    int            damaged;
    u_int          bytes;
    u_int          number; /* of the next frame */
    struct timeval first, last;
} frames;

static void
on_frame(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
    static u_char want[65536];
    frames *f = (frames *)user;

    test_frame(want, h->len, f->number++);
    if (h->caplen != h->len || memcmp(want, data, h->len) != 0)
        f->damaged++;
    if (f->count == 0)
        f->first = h->ts;
    f->last = h->ts;
    f->count++;
    f->bytes += h->len;
}

/* Reads until the capture has been silent for a moment. */
static void
drain(pcap_t *p, pcap_handler handler, void *user)
{
    int rc, silent = 0;

    while (silent < 3) {
        rc = pcap_dispatch(p, -1, handler, (u_char *)user);
        if (rc < 0)
            die("pcap_dispatch", pcap_geterr(p));
        silent = (rc == 0) ? silent + 1 : 0;
    }
}

typedef struct arp_seen {
    u_char marker;
    int    requests;
    int    replies;
} arp_seen;

static void
on_arp(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
    arp_seen *a = (arp_seen *)user;

    if (h->caplen < 42)
        return;
    if (h->len == 60 && data[21] == 1 && data[59] == a->marker && memcmp(data + 50, "FOSSPcap", 8) == 0)
        a->requests++;
    if (data[21] == 2 && memcmp(data + 28, &g_next_hop, 4) == 0 && memcmp(data, g_row.PhysicalAddress, 6) == 0) {
        memcpy(g_next_hop_mac, data + 22, 6);
        a->replies++;
    }
}

/* Asks the next hop for its address, and expects an answer from the network. */
static void
test_arp(void)
{
    static const u_char head[22] = {
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0x08, 0x06, 0, 1, 0x08, 0, 6, 4, 0, 1,
    };
    pcap_t *sender = open_capture("arp", 200, 1), *other = open_capture("arp", 200, 1);
    arp_seen a = {0}, b = {0};
    u_char frame[60] = {0};
    char text[INET_ADDRSTRLEN];
    int rc;

    memcpy(frame, head, sizeof(head));
    memcpy(frame + 6, g_row.PhysicalAddress, 6);
    memcpy(frame + 22, g_row.PhysicalAddress, 6);
    memcpy(frame + 28, &g_local, 4);
    memcpy(frame + 38, &g_next_hop, 4);
    memcpy(frame + 50, "FOSSPcap", 8);
    a.marker = b.marker = frame[59] = (u_char)(GetTickCount64() >> 4);

    rc = pcap_sendpacket(sender, frame, sizeof(frame));
    if (rc != 0)
        printf("      %s\n", pcap_geterr(sender));
    drain(sender, on_arp, &a);
    drain(other, on_arp, &b);
    printf("      who has %s: seen %d and %d times, %d and %d replies\n",
           inet_ntop(AF_INET, &g_next_hop, text, sizeof(text)), a.requests, b.requests, a.replies, b.replies);
    check(rc == 0 && a.replies >= 1 && b.replies >= 1, "an ARP request that was sent is answered");
    check(a.requests == 1 && b.requests == 1, "both the sender and another capture see the request once");
    pcap_close(sender);
    pcap_close(other);
}

static u_int
sum16(const u_char *p, u_int len, u_int sum)
{
    u_int i;

    for (i = 0; i + 1 < len; i += 2)
        sum += get16(p + i);
    return sum;
}

static void
put_checksum(u_char *p, u_int sum)
{
    while (sum >> 16 != 0)
        sum = (sum & 0xffff) + (sum >> 16);
    sum = ~sum;
    p[0] = (u_char)(sum >> 8);
    p[1] = (u_char)sum;
}

/* What a SYN scan does: a hand-made SYN, and the answer from the target. */
static void
test_raw_syn(void)
{
    static const u_char ip_head[10] = {0x45, 0, 0, 44, 0x46, 0x50, 0, 0, 64, IPPROTO_TCP};
    u_char frame[60] = {0}, *ip = frame + 14, *tcp = ip + 20;
    char filter[64];
    seen result = {0};
    ULONGLONG end;
    pcap_t *p;
    int rc;

    result.port = (u_short)(20000 + GetTickCount64() % 20000);
    memcpy(frame, g_next_hop_mac, 6);
    memcpy(frame + 6, g_row.PhysicalAddress, 6);
    frame[12] = 0x08;
    memcpy(ip, ip_head, sizeof(ip_head));
    memcpy(ip + 12, &g_local, 4);
    memcpy(ip + 16, &g_target.sin_addr, 4);
    put_checksum(ip + 10, sum16(ip, 20, 0));
    tcp[0] = (u_char)(result.port >> 8);
    tcp[1] = (u_char)result.port;
    memcpy(tcp + 2, &g_target.sin_port, 2);
    memcpy(tcp + 4, "FOSS", 4);
    tcp[12] = 6 << 4;
    tcp[13] = 0x02;
    tcp[14] = 4; /* window 1024 */
    tcp[20] = 2; /* option: segment size 1460 */
    tcp[21] = 4;
    tcp[22] = 1460 >> 8;
    tcp[23] = 1460 & 0xff;
    put_checksum(tcp + 16, sum16(tcp, 24, sum16(ip + 12, 8, IPPROTO_TCP + 24)));

    sprintf_s(filter, sizeof(filter), "tcp port %u", result.port);
    p = open_capture(filter, 200, 1);
    rc = pcap_sendpacket(p, frame, sizeof(frame));
    end = GetTickCount64() + 5000;
    while (rc == 0 && result.synack == 0 && GetTickCount64() < end) {
        if (pcap_dispatch(p, -1, on_packet, (u_char *)&result) < 0)
            die("pcap_dispatch", pcap_geterr(p));
    }
    print_ids(&result);
    check(rc == 0 && result.syn == 1 && result.synack >= 1, "a hand-made TCP SYN is answered by the target");
    pcap_close(p);
}

static void
test_send_sizes(void)
{
    pcap_t *p = open_capture(TEST_FILTER, 200, 0);
    u_int max = 14 + g_row.Mtu, sizes[6], i;
    u_char *frame = (u_char *)malloc(max + 1);
    frames seen_frames = {0};
    int ok = 1;

    if (frame == NULL)
        die("malloc", "failed");
    sizes[0] = 14;
    sizes[1] = 15;
    sizes[2] = 60;
    sizes[3] = 61;
    sizes[4] = max - 1;
    sizes[5] = max;
    for (i = 0; i < 6; i++) {
        test_frame(frame, sizes[i], i);
        if (pcap_sendpacket(p, frame, (int)sizes[i]) != 0) {
            printf("      %u bytes: %s\n", sizes[i], pcap_geterr(p));
            ok = 0;
        }
    }
    test_frame(frame, max + 1, 0);
    check(pcap_sendpacket(p, frame, 13) != 0 && pcap_sendpacket(p, frame, 0) != 0,
          "a frame without a complete header is refused");
    check(pcap_sendpacket(p, frame, (int)max + 1) != 0, "a frame longer than the MTU allows is refused");
    printf("      %s\n", pcap_geterr(p));
    drain(p, on_frame, &seen_frames);
    check(ok && seen_frames.count == 6 && seen_frames.damaged == 0,
          "frames from 14 bytes to the maximum are sent unchanged");
    free(frame);
    pcap_close(p);
}

static void
test_send_queue(void)
{
    enum { COUNT = 6, GAP = 40000 };
    pcap_t *sender = open_capture("ether proto 0x1234", 200, 0), *other = open_capture(TEST_FILTER, 200, 0);
    pcap_send_queue *queue = pcap_sendqueue_alloc(65536);
    struct pcap_pkthdr h;
    frames seen_frames = {0};
    u_char frame[256];
    u_int sent, i, before_last;
    long us;

    if (queue == NULL)
        die("pcap_sendqueue_alloc", "failed");
    memset(&h, 0, sizeof(h));
    for (i = 0; i < COUNT; i++) {
        /* Over the turn of a second, and lengths that leave the next one unaligned. */
        h.ts.tv_sec = (i < 3) ? 1000 : 1001;
        h.ts.tv_usec = (long)((i < 3) ? 1000000 - (3 - i) * GAP : (i - 3) * GAP);
        h.caplen = h.len = 61 + 2 * i;
        test_frame(frame, h.caplen, i);
        if (pcap_sendqueue_queue(queue, &h, frame) != 0)
            die("pcap_sendqueue_queue", "failed");
    }

    sent = pcap_sendqueue_transmit(sender, queue, 1);
    drain(other, on_frame, &seen_frames);
    us = (seen_frames.last.tv_sec - seen_frames.first.tv_sec) * 1000000 + seen_frames.last.tv_usec - seen_frames.first.tv_usec;
    printf("      %u of %u bytes, %d frames in %ld us\n", sent, queue->len, seen_frames.count, us);
    check(sent == queue->len && seen_frames.count == COUNT && seen_frames.damaged == 0, "a send queue is sent");
    check(us >= (COUNT - 1) * GAP - 5000 && us < (COUNT - 1) * GAP + 100000, "a send queue keeps the time between frames");

    /* Cut in the last frame: what precedes it is sent, and that is reported. */
    before_last = queue->len - (16 + 61 + 2 * (COUNT - 1));
    queue->len -= 1;
    memset(&seen_frames, 0, sizeof(seen_frames));
    sent = pcap_sendqueue_transmit(sender, queue, 0);
    drain(other, on_frame, &seen_frames);
    printf("      %u of %u bytes, %d frames\n", sent, queue->len, seen_frames.count);
    check(sent == before_last && seen_frames.count == COUNT - 1, "a damaged send queue is sent up to the damage");
    pcap_sendqueue_destroy(queue);
    pcap_close(sender);
    pcap_close(other);
}

/* Faster than the adapter can send: the driver has to slow the program down. */
static void
test_send_many(void)
{
    enum { COUNT = 5000 };
    pcap_t *sender = open_capture("ether proto 0x1234", 200, 0), *other = open_capture(TEST_FILTER, 200, 0);
    frames seen_frames = {0};
    ULONGLONG start = GetTickCount64();
    u_char frame[60];
    int i, errors = 0;

    for (i = 0; i < COUNT; i++) {
        test_frame(frame, sizeof(frame), (u_int)i);
        if (pcap_sendpacket(sender, frame, sizeof(frame)) != 0 && errors++ == 0)
            printf("      frame %d: %s\n", i, pcap_geterr(sender));
    }
    printf("      %d frames in %llu ms, %d errors\n", COUNT, GetTickCount64() - start, errors);
    drain(other, on_frame, &seen_frames);
    printf("      %d captured, %d damaged or out of order\n", seen_frames.count, seen_frames.damaged);
    check(errors == 0 && seen_frames.count == COUNT && seen_frames.damaged == 0, "many frames in a row are all sent");
    pcap_close(sender);
    pcap_close(other);
}

/* Not reachable through this build of wpcap.dll, so Packet.dll is used directly. */
static void
test_loopback(void)
{
    HMODULE dll = GetModuleHandleW(L"Packet.dll");
    LPADAPTER(*open_adapter)(PCHAR);
    VOID(*close_adapter)(LPADAPTER);
    BOOLEAN(*set_loopback)(LPADAPTER, UINT);
    BOOLEAN(*set_buff)(LPADAPTER, int);
    BOOLEAN(*set_bpf)(LPADAPTER, struct bpf_program *);
    BOOLEAN(*set_writes)(LPADAPTER, int);
    BOOLEAN(*send_packet)(LPADAPTER, LPPACKET, BOOLEAN);
    BOOLEAN(*get_stats)(LPADAPTER, struct bpf_stat *);
    pcap_t *other = open_capture(TEST_FILTER, 200, 0);
    struct bpf_program program;
    struct bpf_stat off, on;
    frames seen_frames = {0};
    LPADAPTER adapter;
    PACKET packet;
    u_char frame[60];
    int ok;

    if (dll == NULL)
        die("Packet.dll", "not loaded");
    *(FARPROC *)&open_adapter = GetProcAddress(dll, "PacketOpenAdapter");
    *(FARPROC *)&close_adapter = GetProcAddress(dll, "PacketCloseAdapter");
    *(FARPROC *)&set_loopback = GetProcAddress(dll, "PacketSetLoopbackBehavior");
    *(FARPROC *)&set_buff = GetProcAddress(dll, "PacketSetBuff");
    *(FARPROC *)&set_bpf = GetProcAddress(dll, "PacketSetBpf");
    *(FARPROC *)&set_writes = GetProcAddress(dll, "PacketSetNumWrites");
    *(FARPROC *)&send_packet = GetProcAddress(dll, "PacketSendPacket");
    *(FARPROC *)&get_stats = GetProcAddress(dll, "PacketGetStatsEx");
    adapter = open_adapter(g_device);
    if (adapter == NULL)
        die("PacketOpenAdapter", "failed");
    if (pcap_compile(other, &program, TEST_FILTER, 1, PCAP_NETMASK_UNKNOWN) != 0)
        die("pcap_compile", pcap_geterr(other));

    memset(&packet, 0, sizeof(packet));
    packet.Buffer = frame;
    packet.Length = sizeof(frame);
    memset(&off, 0, sizeof(off));
    memset(&on, 0, sizeof(on));
    ok = set_buff(adapter, 65536) && set_bpf(adapter, &program);
    test_frame(frame, sizeof(frame), 0);
    ok = ok && set_loopback(adapter, NPF_DISABLE_LOOPBACK) && send_packet(adapter, &packet, TRUE) && get_stats(adapter, &off);
    test_frame(frame, sizeof(frame), 1);
    ok = ok && set_loopback(adapter, NPF_ENABLE_LOOPBACK) && send_packet(adapter, &packet, TRUE) && get_stats(adapter, &on);
    drain(other, on_frame, &seen_frames);
    printf("      the sender captured %u, then %u; another capture %d\n", off.bs_capt, on.bs_capt, seen_frames.count);
    check(ok && off.bs_capt == 0 && on.bs_capt == 1 && seen_frames.count == 2 && seen_frames.damaged == 0,
          "loopback can be turned off for the sender alone");

    ok = set_writes(adapter, 3) && send_packet(adapter, &packet, TRUE) && get_stats(adapter, &on);
    check(ok && on.bs_capt == 4, "a frame can be sent several times with one call");

    pcap_freecode(&program);
    close_adapter(adapter);
    pcap_close(other);
}

/* Sends until it keeps failing, which it does when the adapter goes away. */
static DWORD WINAPI
send_thread(void *param)
{
    pcap_t *p = (pcap_t *)param;
    u_char frame[60];
    DWORD sent = 0;
    int failed = 0;

    test_frame(frame, sizeof(frame), 0);
    while (failed < 50) {
        if (pcap_sendpacket(p, frame, sizeof(frame)) == 0) {
            failed = 0;
            /* Always something in progress, without flooding the network. */
            if (++sent % 16 == 0)
                Sleep(1);
        } else {
            failed++;
            Sleep(10);
        }
    }
    return sent;
}

static int
until_removed(void)
{
    seen result = {0};
    pcap_t *p, *sender = open_capture("ether proto 0x1234", 200, 0);
    HANDLE thread = CreateThread(NULL, 0, send_thread, sender, 0, NULL);
    ULONGLONG end = GetTickCount64() + 120000;
    DWORD sent = 0, waited;
    int rc = 0;

    if (thread == NULL)
        die("CreateThread", "failed");
    g_promiscuous = 1; /* the driver has to turn it off by itself */
    p = open_capture(NULL, 200, 0);

    printf("ready\n");
    fflush(stdout);
    while (rc >= 0 && GetTickCount64() < end)
        rc = pcap_dispatch(p, -1, on_packet, (u_char *)&result);
    printf("      %d packets, then: %s\n", result.total, (rc < 0) ? pcap_geterr(p) : "no error");
    check(rc == PCAP_ERROR, "a capture ends with an error when the adapter goes away");
    waited = WaitForSingleObject(thread, 10000);
    GetExitCodeThread(thread, &sent);
    printf("      %lu frames sent\n", (waited == WAIT_OBJECT_0) ? sent : 0);
    check(waited == WAIT_OBJECT_0 && sent > 0, "sending ends with an error when the adapter goes away");
    if (waited != WAIT_OBJECT_0)
        exit(1); /* the handle is still in use */
    CloseHandle(thread);
    pcap_close(sender);
    pcap_close(p);
    return g_failures != 0;
}

int
main(int argc, char **argv)
{
    int removal = argc == 4 && strcmp(argv[1], "--until-removed") == 0;
    WSADATA wsa;

    if (argc != 3 && !removal) {
        printf("usage: fptest [--until-removed] <host> <port>\n");
        return 2;
    }
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        die("WSAStartup", "failed");
    printf("      %s, %u-bit process\n", pcap_lib_version(), (unsigned)(sizeof(void *) * 8));
    resolve(argv[argc - 2], argv[argc - 1]);
    find_device();
    find_route();
    if (removal)
        return until_removed();

    test_handshake();
    test_timeout();
    test_event();
    test_breakloop();
    test_promiscuous();
    test_no_such_device();
    test_arp();
    test_raw_syn();
    test_send_sizes();
    test_send_queue();
    test_send_many();
    test_loopback();
    g_promiscuous = 1;
    test_arp();
    g_promiscuous = 0;
    printf("%s\n", (g_failures == 0) ? "all tests passed" : "THERE WERE FAILURES");
    return g_failures != 0;
}
