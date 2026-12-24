/*
 * End-to-end test of an installed driver, through wpcap.dll only.
 *
 *   fptest <host> <port>                 run the tests
 *   fptest --until-removed <host> <port> capture until the adapter goes away
 *
 * The tests open TCP connections to <host>:<port> and check that the handshake
 * is captured on the adapter that leads there.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <pcap/pcap.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static struct sockaddr_in g_target;
static struct in_addr g_local;
static char g_device[256];
static int g_failures;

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
    int n = s->syn + s->synack;
    packet_id *id = &s->ids[n];

    if (n >= MAX_IDS)
        return;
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

    for (i = 0; i < s->syn + s->synack && i < MAX_IDS; i++) {
        id = &s->ids[i];
        printf("        %ld.%06ld %s id 0x%04x ttl %u sum 0x%04x len %u seq %u ack %u\n",
               (long)id->time.tv_sec, (long)id->time.tv_usec, (id->kind == 'S') ? "SYN    " : "SYN-ACK",
               id->ip_id, id->ttl, id->ip_checksum, id->length, id->seq, id->ack);
    }
}

/*
 * Whether a packet was captured twice. Some networks deliver a second copy of
 * the SYN-ACK, identical and tens of milliseconds later, so the packet alone
 * does not tell. A driver that sees one packet twice does so within
 * microseconds.
 */
#define DUPLICATE_US 5000

static int
has_duplicate(const seen *s)
{
    int n = min(s->syn + s->synack, MAX_IDS), i, j;

    for (i = 0; i < n; i++) {
        for (j = i + 1; j < n; j++) {
            const packet_id *a = &s->ids[i], *b = &s->ids[j];
            long long us = ((long long)b->time.tv_sec - a->time.tv_sec) * 1000000 + b->time.tv_usec - a->time.tv_usec;

            if (a->kind == b->kind && a->seq == b->seq && a->ack == b->ack && us < DUPLICATE_US)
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
    int i, ok = 1;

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
            ok = ok && result[i].syn >= 1 && result[i].synack >= 1 && !has_duplicate(&result[i]);
    }
    print_ids(&result[0]);
    check(pcap_datalink(p[3]) == DLT_EN10MB, "the link type is Ethernet");
    check(pcap_stats(p[3], &stats) == 0 && stats.ps_recv >= (u_int)result[3].total,
          "statistics cover the packets delivered");
    printf("      received %u, dropped %u\n", stats.ps_recv, stats.ps_drop);
    for (i = 0; i < CAPTURES; i++)
        pcap_close(p[i]);
    sprintf_s(text, sizeof(text), "a TCP handshake is captured once by each of %d captures", CAPTURES);
    check(ok, text);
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

/* What Wireshark does by default; it must not fail although it has no effect. */
static void
test_promiscuous(void)
{
    char errbuf[PCAP_ERRBUF_SIZE] = "";
    pcap_t *p = pcap_open_live(g_device, 262144, 1, 100, errbuf);

    if (p == NULL)
        printf("      %s\n", errbuf);
    check(p != NULL, "a capture that asks for promiscuous mode opens");
    if (p != NULL)
        pcap_close(p);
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

static int
until_removed(void)
{
    seen result = {0};
    pcap_t *p = open_capture(NULL, 200, 0);
    ULONGLONG end = GetTickCount64() + 120000;
    int rc = 0;

    printf("ready\n");
    fflush(stdout);
    while (rc >= 0 && GetTickCount64() < end)
        rc = pcap_dispatch(p, -1, on_packet, (u_char *)&result);
    printf("      %d packets, then: %s\n", result.total, (rc < 0) ? pcap_geterr(p) : "no error");
    check(rc == PCAP_ERROR, "a capture ends with an error when the adapter goes away");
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
    if (removal)
        return until_removed();

    test_handshake();
    test_timeout();
    test_event();
    test_breakloop();
    test_promiscuous();
    test_no_such_device();
    printf("%s\n", (g_failures == 0) ? "all tests passed" : "THERE WERE FAILURES");
    return g_failures != 0;
}
