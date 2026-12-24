/*
 * End-to-end test of capturing and sending inside the computer, through
 * wpcap.dll and an installed driver.
 *
 *   looptest            run the tests
 *   looptest --hold <event>
 *                       capture until killed; sets the event when it has begun
 *   looptest --traffic  capture and send, amid traffic, until something is
 *                       written to standard input
 *
 * All packets that this sends stay in the computer.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <pcap/pcap.h>

#include "Packet32.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define DEVICE "\\Device\\NPF_Loopback"

/* The first four bytes of a packet. */
#define FAMILY_IPV4 2u
#define FAMILY_IPV6 24u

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

/* ---- Addresses ---- */

typedef struct address {
    char                    name[INET6_ADDRSTRLEN];
    struct sockaddr_storage sa;
    int                     len;
    u_int                   family; /* FAMILY_* */
} address;

static address
make_address(const char *text)
{
    struct sockaddr_in *in;
    struct sockaddr_in6 *in6;
    address a;

    memset(&a, 0, sizeof(a));
    strcpy_s(a.name, sizeof(a.name), text);
    in = (struct sockaddr_in *)&a.sa;
    in6 = (struct sockaddr_in6 *)&a.sa;
    if (inet_pton(AF_INET, text, &in->sin_addr) == 1) {
        in->sin_family = AF_INET;
        a.len = sizeof(*in);
        a.family = FAMILY_IPV4;
    } else if (inet_pton(AF_INET6, text, &in6->sin6_addr) == 1) {
        in6->sin6_family = AF_INET6;
        a.len = sizeof(*in6);
        a.family = FAMILY_IPV6;
    } else {
        die("address", text);
    }
    return a;
}

static void
set_port(address *a, u_short port)
{
    /* At the same place in both structures. */
    ((struct sockaddr_in *)&a->sa)->sin_port = htons(port);
}

/* The computer's own address on the way out. Connecting a UDP socket sends nothing. */
static int
own_address(address *own)
{
    address away = make_address("192.0.2.1");
    struct sockaddr_in local;
    int len = sizeof(local), ok;
    char text[INET_ADDRSTRLEN];
    SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);

    set_port(&away, 9);
    ok = s != INVALID_SOCKET && connect(s, (struct sockaddr *)&away.sa, away.len) == 0 &&
         getsockname(s, (struct sockaddr *)&local, &len) == 0;
    closesocket(s);
    if (ok)
        *own = make_address(inet_ntop(AF_INET, &local.sin_addr, text, sizeof(text)));
    return ok;
}

/* ---- Captures ---- */

static pcap_t *
open_device(const char *device, const char *filter)
{
    char errbuf[PCAP_ERRBUF_SIZE];
    struct bpf_program program;
    pcap_t *p = pcap_create(device, errbuf);
    int rc;

    if (p == NULL)
        die("pcap_create", errbuf);
    pcap_set_snaplen(p, 262144);
    pcap_set_timeout(p, 100);
    pcap_set_immediate_mode(p, 1);
    pcap_set_buffer_size(p, 0x1000000);
    pcap_set_promisc(p, 1); /* as dumpcap does; it has no meaning here */
    rc = pcap_activate(p);
    if (rc < 0)
        die("pcap_activate", (rc == PCAP_ERROR) ? pcap_geterr(p) : pcap_statustostr(rc));
    if (filter != NULL) {
        if (pcap_compile(p, &program, filter, 1, PCAP_NETMASK_UNKNOWN) != 0 || pcap_setfilter(p, &program) != 0)
            die(filter, pcap_geterr(p));
        pcap_freecode(&program);
    }
    return p;
}

static unsigned
get16(const u_char *p)
{
    return ((unsigned)p[0] << 8) | p[1];
}

/* What was seen of the packets to or from one port, or of one ping. */
typedef struct seen {
    u_int   family; /* expected */
    u_short port;   /* of the listener or the target; for a ping its identifier */
    int     total;
    int     other;  /* packets that should not be there */
    int     syn, synack, rst, data, requests, replies;
    int     quiet;  /* do not print the packets */
} seen;

#define DATA_LEN 1000

static void
on_packet(u_char *user, const struct pcap_pkthdr *h, const u_char *data)
{
    seen *s = (seen *)user;
    const u_char *ip = data + 4, *l4;
    u_int family = 0;
    unsigned protocol, hdrlen, payload;
    char what[80] = "";

    s->total++;
    if (h->caplen >= 4)
        memcpy(&family, data, 4);
    if (family != s->family || h->caplen != h->len) {
        s->other++;
        return;
    }
    if (family == FAMILY_IPV4) {
        protocol = ip[9];
        hdrlen = (ip[0] & 15u) * 4;
    } else {
        protocol = ip[6];
        hdrlen = 40;
    }
    l4 = ip + hdrlen;
    payload = h->len - 4 - hdrlen;

    if (protocol == IPPROTO_TCP && (get16(l4) == s->port || get16(l4 + 2) == s->port)) {
        payload -= (l4[12] >> 4) * 4u;
        s->syn += (l4[13] & 0x12) == 0x02;
        s->synack += (l4[13] & 0x12) == 0x12;
        s->rst += (l4[13] & 0x04) != 0;
        s->data += payload >= DATA_LEN;
        sprintf_s(what, sizeof(what), "%u > %u flags 0x%02x, %u bytes", get16(l4), get16(l4 + 2), l4[13], payload);
    } else if ((protocol == IPPROTO_ICMP || protocol == IPPROTO_ICMPV6) && get16(l4 + 4) == s->port) {
        s->requests += l4[0] == ((protocol == IPPROTO_ICMP) ? 8 : 128);
        s->replies += l4[0] == ((protocol == IPPROTO_ICMP) ? 0 : 129);
        sprintf_s(what, sizeof(what), "ICMP type %u", l4[0]);
    } else {
        s->other++;
        sprintf_s(what, sizeof(what), "protocol %u", protocol);
    }
    if (!s->quiet)
        printf("        %ld.%06ld family %u len %u: %s\n", (long)h->ts.tv_sec, (long)h->ts.tv_usec, family, h->len, what);
}

/* Reads until the capture has been silent for a moment. */
static void
drain(pcap_t *p, seen *s)
{
    int rc, silent = 0;

    while (silent < 5) {
        rc = pcap_dispatch(p, -1, on_packet, (u_char *)s);
        if (rc < 0)
            die("pcap_dispatch", pcap_geterr(p));
        silent = (rc == 0) ? silent + 1 : 0;
    }
}

/* ---- Traffic ---- */

static SOCKET
listener(address *at)
{
    SOCKET s = socket(at->sa.ss_family, SOCK_STREAM, 0);
    int len = at->len;

    set_port(at, 0);
    if (s == INVALID_SOCKET || bind(s, (struct sockaddr *)&at->sa, at->len) != 0 || listen(s, 5) != 0 ||
        getsockname(s, (struct sockaddr *)&at->sa, &len) != 0)
        die("listen", at->name);
    return s;
}

static u_short
port_of(const address *a)
{
    return ntohs(((const struct sockaddr_in *)&a->sa)->sin_port);
}

/*
 * One connection that carries DATA_LEN bytes. Returns 0 if Windows has run out
 * of ports or buffers for it; any other error ends the program.
 */
static int
try_talk(SOCKET s, const address *at)
{
    static char data[DATA_LEN];
    char buffer[DATA_LEN];
    SOCKET a = socket(at->sa.ss_family, SOCK_STREAM, 0), b;
    int n, done = 0;

    if (a == INVALID_SOCKET || connect(a, (const struct sockaddr *)&at->sa, at->len) != 0) {
        n = WSAGetLastError();
        if (n == WSAEADDRINUSE || n == WSAENOBUFS) {
            closesocket(a);
            return 0;
        }
        printf("      error %d\n", n);
        die("connect", at->name);
    }
    b = accept(s, NULL, NULL);
    if (b == INVALID_SOCKET || send(a, data, sizeof(data), 0) != sizeof(data))
        die("send", at->name);
    while (done < DATA_LEN && (n = recv(b, buffer, sizeof(buffer), 0)) > 0)
        done += n;
    if (done != DATA_LEN)
        die("recv", at->name);
    closesocket(a);
    closesocket(b);
    return 1;
}

static void
talk(SOCKET s, const address *at)
{
    if (!try_talk(s, at))
        die("connect", "out of ports or buffers");
}

/* ---- Packets of our own ---- */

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

/*
 * An IP packet with the address as both source and destination. The caller has
 * put 'len' bytes at the place returned by payload_of(). Returns the length of
 * the whole.
 */
static u_char *
payload_of(u_char *packet, const address *a)
{
    return packet + 4 + ((a->family == FAMILY_IPV4) ? 20 : 40);
}

static u_int
finish_packet(u_char *packet, const address *a, u_char protocol, u_int len, u_int checksum_at)
{
    u_char *ip = packet + 4, *l4 = payload_of(packet, a);
    u_int sum = 0;

    memcpy(packet, &a->family, 4);
    memset(ip, 0, (size_t)(l4 - ip));
    if (a->family == FAMILY_IPV4) {
        ip[0] = 0x45;
        ip[2] = (u_char)((20 + len) >> 8);
        ip[3] = (u_char)(20 + len);
        ip[4] = 0x46;
        ip[5] = 0x50;
        ip[8] = 64;
        ip[9] = protocol;
        memcpy(ip + 12, &((const struct sockaddr_in *)&a->sa)->sin_addr, 4);
        memcpy(ip + 16, ip + 12, 4);
        put_checksum(ip + 10, sum16(ip, 20, 0));
        if (protocol != IPPROTO_ICMP)
            sum = sum16(ip + 12, 8, protocol + len);
    } else {
        ip[0] = 0x60;
        ip[4] = (u_char)(len >> 8);
        ip[5] = (u_char)len;
        ip[6] = protocol;
        ip[7] = 64;
        memcpy(ip + 8, &((const struct sockaddr_in6 *)&a->sa)->sin6_addr, 16);
        memcpy(ip + 24, ip + 8, 16);
        sum = sum16(ip + 8, 32, protocol + len);
    }
    l4[checksum_at] = l4[checksum_at + 1] = 0;
    put_checksum(l4 + checksum_at, sum16(l4, len, sum));
    return (u_int)(l4 - packet) + len;
}

static u_int
make_syn(u_char *packet, const address *a, u_short from, u_short to)
{
    u_char *tcp = payload_of(packet, a);

    memset(tcp, 0, 24);
    tcp[0] = (u_char)(from >> 8);
    tcp[1] = (u_char)from;
    tcp[2] = (u_char)(to >> 8);
    tcp[3] = (u_char)to;
    memcpy(tcp + 4, "FOSS", 4);
    tcp[12] = 6 << 4;
    tcp[13] = 0x02;
    tcp[14] = 4; /* window 1024 */
    tcp[20] = 2; /* option: segment size 1460 */
    tcp[21] = 4;
    tcp[22] = 1460 >> 8;
    tcp[23] = 1460 & 0xff;
    return finish_packet(packet, a, IPPROTO_TCP, 24, 16);
}

static u_int
make_ping(u_char *packet, const address *a, u_short id)
{
    u_char *icmp = payload_of(packet, a);

    memset(icmp, 0, 40);
    icmp[0] = (a->family == FAMILY_IPV4) ? 8 : 128;
    icmp[4] = (u_char)(id >> 8);
    icmp[5] = (u_char)id;
    icmp[7] = 1;
    memcpy(icmp + 8, "FOSSPcap", 8);
    return finish_packet(packet, a, (a->family == FAMILY_IPV4) ? IPPROTO_ICMP : IPPROTO_ICMPV6, 40, 2);
}

/* ---- Tests ---- */

static void
test_listed(void)
{
    char errbuf[PCAP_ERRBUF_SIZE], text[INET6_ADDRSTRLEN];
    pcap_if_t *all, *dev;
    pcap_addr_t *addr;
    int v4 = 0, v6 = 0;

    if (pcap_findalldevs(&all, errbuf) != 0)
        die("pcap_findalldevs", errbuf);
    for (dev = all; dev != NULL && strcmp(dev->name, DEVICE) != 0; dev = dev->next) {
    }
    check(dev != NULL, DEVICE " is listed");
    if (dev == NULL)
        exit(1);
    printf("      %s, flags 0x%x\n", (dev->description != NULL) ? dev->description : "(no description)", dev->flags);
    for (addr = dev->addresses; addr != NULL; addr = addr->next) {
        if (addr->addr != NULL && addr->addr->sa_family == AF_INET) {
            inet_ntop(AF_INET, &((struct sockaddr_in *)addr->addr)->sin_addr, text, sizeof(text));
            v4 += strcmp(text, "127.0.0.1") == 0;
            printf("        %s\n", text);
        } else if (addr->addr != NULL && addr->addr->sa_family == AF_INET6) {
            inet_ntop(AF_INET6, &((struct sockaddr_in6 *)addr->addr)->sin6_addr, text, sizeof(text));
            v6 += strcmp(text, "::1") == 0;
            printf("        %s\n", text);
        }
    }
    check((dev->flags & PCAP_IF_LOOPBACK) != 0 && v4 == 1 && v6 == 1, "it is marked as loopback and has the addresses 127.0.0.1 and ::1");
    pcap_freealldevs(all);
}

/* A connection must be seen by a capture with a filter and one without. */
static void
test_capture(const address *where)
{
    address at = *where;
    char filter[80], text[160];
    SOCKET s = listener(&at);
    seen a = {0}, b = {0}, c = {0};
    pcap_t *p, *all, *other;

    a.family = b.family = c.family = at.family;
    a.port = b.port = c.port = port_of(&at);
    sprintf_s(filter, sizeof(filter), "%s and tcp port %u", (at.family == FAMILY_IPV4) ? "ip" : "ip6", a.port);
    p = open_device(DEVICE, filter);
    all = open_device(DEVICE, NULL);
    other = open_device(DEVICE, (at.family == FAMILY_IPV4) ? "ip6 and tcp port 1" : "ip and tcp port 1");
    talk(s, &at);
    drain(p, &a);
    b.quiet = 1;
    drain(all, &b);
    drain(other, &c);
    printf("      %s: with a filter SYN %d, SYN-ACK %d, data %d; without SYN %d, SYN-ACK %d, data %d, and %d others\n", at.name,
           a.syn, a.synack, a.data, b.syn, b.synack, b.data, b.other);
    sprintf_s(text, sizeof(text), "a connection to %s is captured, every packet once", at.name);
    check(a.syn == 1 && a.synack == 1 && a.data == 1 && a.other == 0 && b.syn == 1 && b.synack == 1 && b.data == 1 && c.total == 0, text);
    check(pcap_datalink(p) == DLT_NULL, "the link type is DLT_NULL");
    pcap_close(p);
    pcap_close(all);
    pcap_close(other);
    closesocket(s);
}

/* What Nmap does: one handle sends, another captures. */
static void
test_syn(const address *where, int listening)
{
    address at = *where;
    char filter[64], text[160];
    SOCKET s = listener(&at);
    u_short from = (u_short)(20000 + GetTickCount64() % 20000);
    seen a = {0}, b = {0};
    pcap_t *sender, *p;
    u_char packet[128];
    u_int len;
    int rc;

    a.family = b.family = at.family;
    a.port = b.port = port_of(&at);
    if (!listening)
        closesocket(s);
    sprintf_s(filter, sizeof(filter), "tcp port %u", from);
    sender = open_device(DEVICE, filter);
    p = open_device(DEVICE, filter);
    len = make_syn(packet, &at, from, a.port);
    rc = pcap_sendpacket(sender, packet, (int)len);
    if (rc != 0)
        printf("      %s\n", pcap_geterr(sender));
    drain(p, &a);
    b.quiet = 1;
    drain(sender, &b);
    printf("      %s: SYN %d, SYN-ACK %d, RST %d; the sender: SYN %d, SYN-ACK %d, RST %d\n", at.name, a.syn, a.synack, a.rst, b.syn,
           b.synack, b.rst);
    sprintf_s(text, sizeof(text), "a hand-made SYN to %s port of %s is answered", listening ? "an open" : "a closed", at.name);
    check(rc == 0 && a.syn == 1 && b.syn == 1 && (listening ? a.synack >= 1 && b.synack >= 1 : a.synack == 0 && a.rst == 1), text);
    pcap_close(sender);
    pcap_close(p);
    if (listening)
        closesocket(s);
}

static void
test_ping(const address *at)
{
    pcap_t *p = open_device(DEVICE, (at->family == FAMILY_IPV4) ? "icmp" : "icmp6");
    seen s = {0};
    u_char packet[128];
    char text[160];
    u_int len;
    int rc;

    s.family = at->family;
    s.port = (u_short)GetCurrentProcessId();
    len = make_ping(packet, at, s.port);
    rc = pcap_sendpacket(p, packet, (int)len);
    if (rc != 0)
        printf("      %s\n", pcap_geterr(p));
    drain(p, &s);
    sprintf_s(text, sizeof(text), "a hand-made ping to %s is answered", at->name);
    check(rc == 0 && s.requests == 1 && s.replies == 1, text);
    pcap_close(p);
}

/*
 * The sender can choose not to see its own packets. Not reachable through this
 * build of wpcap.dll, so Packet.dll is used directly.
 */
static void
test_skip_own(const address *where)
{
    static const UINT modes[2] = {NPF_DISABLE_LOOPBACK, NPF_ENABLE_LOOPBACK};
    HMODULE dll = GetModuleHandleW(L"Packet.dll");
    LPADAPTER(*open_adapter)(PCHAR);
    VOID(*close_adapter)(LPADAPTER);
    BOOLEAN(*set_loopback)(LPADAPTER, UINT);
    BOOLEAN(*set_buff)(LPADAPTER, int);
    BOOLEAN(*set_bpf)(LPADAPTER, struct bpf_program *);
    BOOLEAN(*send_packet)(LPADAPTER, LPPACKET, BOOLEAN);
    BOOLEAN(*get_stats)(LPADAPTER, struct bpf_stat *);
    u_short from = (u_short)(41000 + GetTickCount64() % 5000);
    pcap_t *p = open_device(DEVICE, NULL);
    struct bpf_program program;
    struct bpf_stat stats[2];
    LPADAPTER adapter;
    PACKET packet;
    u_char data[128];
    char filter[32];
    int ok, i;

    if (dll == NULL)
        die("Packet.dll", "not loaded");
    *(FARPROC *)&open_adapter = GetProcAddress(dll, "PacketOpenAdapter");
    *(FARPROC *)&close_adapter = GetProcAddress(dll, "PacketCloseAdapter");
    *(FARPROC *)&set_loopback = GetProcAddress(dll, "PacketSetLoopbackBehavior");
    *(FARPROC *)&set_buff = GetProcAddress(dll, "PacketSetBuff");
    *(FARPROC *)&set_bpf = GetProcAddress(dll, "PacketSetBpf");
    *(FARPROC *)&send_packet = GetProcAddress(dll, "PacketSendPacket");
    *(FARPROC *)&get_stats = GetProcAddress(dll, "PacketGetStatsEx");
    adapter = open_adapter(DEVICE);
    if (adapter == NULL)
        die("PacketOpenAdapter", "failed");
    /* Only the SYN, not the RST that answers it. */
    sprintf_s(filter, sizeof(filter), "tcp src port %u", from);
    if (pcap_compile(p, &program, filter, 1, PCAP_NETMASK_UNKNOWN) != 0)
        die("pcap_compile", pcap_geterr(p));
    memset(stats, 0, sizeof(stats));
    memset(&packet, 0, sizeof(packet));
    packet.Buffer = data;
    packet.Length = make_syn(data, where, from, 1);
    ok = set_buff(adapter, 65536) && set_bpf(adapter, &program);
    for (i = 0; i < 2; i++) {
        ok = ok && set_loopback(adapter, modes[i]) && send_packet(adapter, &packet, TRUE);
        Sleep(200);
        ok = ok && get_stats(adapter, &stats[i]);
    }
    printf("      the sender captured %u, then %u\n", stats[0].bs_capt, stats[1].bs_capt);
    check(ok && stats[0].bs_capt == 0 && stats[1].bs_capt == 1, "the sender can leave out its own packets");
    pcap_freecode(&program);
    close_adapter(adapter);
    pcap_close(p);
}

/* What must not be sent. */
static void
test_refused(void)
{
    static const char *const away[] = {"192.0.2.1", "255.255.255.255", "224.0.0.1", "0.0.0.0", "2001:db8::1", "ff02::1", "::"};
    pcap_t *p = open_device(DEVICE, NULL);
    address local = make_address("127.0.0.1"), a;
    u_char packet[128];
    u_int len, i, family;
    int ok = 1;

    for (i = 0; i < sizeof(away) / sizeof(away[0]); i++) {
        a = make_address(away[i]);
        len = make_ping(packet, &a, 1);
        if (pcap_sendpacket(p, packet, (int)len) == 0) {
            printf("      sent to %s\n", away[i]);
            ok = 0;
        } else if (i == 0) {
            printf("      %s\n", pcap_geterr(p));
        }
    }
    check(ok, "packets for other computers are refused");

    len = make_ping(packet, &local, 1);
    ok = pcap_sendpacket(p, packet, (int)len - 1) != 0 && pcap_sendpacket(p, packet, (int)len + 1) != 0 &&
         pcap_sendpacket(p, packet, 4) != 0 && pcap_sendpacket(p, packet, 1) != 0;
    for (family = 0; family < 40; family++) {
        memcpy(packet, &family, 4);
        if (family != FAMILY_IPV4 && pcap_sendpacket(p, packet, (int)len) == 0)
            ok = 0;
    }
    printf("      %s\n", pcap_geterr(p));
    check(ok, "damaged packets are refused");
    pcap_close(p);
}

/* What is captured on an ordinary adapter must not be here, and the other way around. */
static void
test_separate(const address *own)
{
    char errbuf[PCAP_ERRBUF_SIZE], filter[64], text[INET_ADDRSTRLEN], *name = NULL;
    address at = *own;
    pcap_if_t *all, *dev;
    pcap_addr_t *addr;
    seen a = {0};
    SOCKET s;
    pcap_t *p;

    if (pcap_findalldevs(&all, errbuf) != 0)
        die("pcap_findalldevs", errbuf);
    for (dev = all; dev != NULL; dev = dev->next) {
        for (addr = dev->addresses; addr != NULL; addr = addr->next) {
            if (addr->addr != NULL && addr->addr->sa_family == AF_INET &&
                strcmp(inet_ntop(AF_INET, &((struct sockaddr_in *)addr->addr)->sin_addr, text, sizeof(text)), own->name) == 0)
                name = dev->name;
        }
    }
    if (name == NULL)
        die("no adapter with the address", own->name);
    s = listener(&at);
    a.port = port_of(&at);
    sprintf_s(filter, sizeof(filter), "tcp port %u", a.port);
    p = open_device(name, filter);
    talk(s, &at);
    drain(p, &a);
    check(a.total == 0, "traffic to the computer's own address is not captured on its network adapter");
    pcap_close(p);
    pcap_freealldevs(all);
    closesocket(s);
}

/* Handles that come and go while there is traffic. */
static void
test_reopen(const address *where)
{
    enum { ROUNDS = 50 };
    address at = *where;
    SOCKET s = listener(&at);
    ULONGLONG start = GetTickCount64();
    int i;

    for (i = 0; i < ROUNDS; i++) {
        pcap_t *p = open_device(DEVICE, NULL);

        talk(s, &at);
        pcap_close(p);
    }
    printf("      %d captures in %llu ms\n", ROUNDS, GetTickCount64() - start);
    check(1, "captures can be opened and closed amid traffic");
    closesocket(s);
}

/* What the first process that captures sets up must outlive it. */
static void
test_first_process(const address *where)
{
    char path[MAX_PATH], command[MAX_PATH + 80], event_name[40];
    PROCESS_INFORMATION child;
    STARTUPINFOA startup;
    address at = *where;
    SOCKET s = listener(&at);
    seen a = {0};
    HANDLE event;
    pcap_t *p;
    int ready;

    sprintf_s(event_name, sizeof(event_name), "looptest-%lu", GetCurrentProcessId());
    event = CreateEventA(NULL, TRUE, FALSE, event_name);
    GetModuleFileNameA(NULL, path, sizeof(path));
    sprintf_s(command, sizeof(command), "\"%s\" --hold %s", path, event_name);
    memset(&startup, 0, sizeof(startup));
    startup.cb = sizeof(startup);
    if (event == NULL || !CreateProcessA(NULL, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child))
        die("CreateProcess", command);
    ready = WaitForSingleObject(event, 10000) == WAIT_OBJECT_0;
    p = open_device(DEVICE, "tcp[tcpflags] & tcp-syn != 0");
    TerminateProcess(child.hProcess, 0);
    WaitForSingleObject(child.hProcess, 10000);
    Sleep(1000);

    a.family = at.family;
    a.port = port_of(&at);
    talk(s, &at);
    drain(p, &a);
    check(ready && a.syn == 1 && a.synack == 1, "a capture goes on when the process that was first is killed");
    pcap_close(p);
    CloseHandle(child.hThread);
    CloseHandle(child.hProcess);
    CloseHandle(event);
    closesocket(s);
}

static int
hold(const char *event_name)
{
    HANDLE event = OpenEventA(EVENT_MODIFY_STATE, FALSE, event_name);

    if (event == NULL)
        die("OpenEvent", event_name);
    (void)open_device(DEVICE, NULL);
    SetEvent(event);
    Sleep(60000);
    return 1;
}

static void
test_many(const address *where)
{
    enum { COUNT = 5000 };
    pcap_t *sender = open_device(DEVICE, "tcp port 1"), *p = open_device(DEVICE, (where->family == FAMILY_IPV4) ? "icmp" : "icmp6");
    ULONGLONG start = GetTickCount64();
    u_char packet[128];
    struct pcap_stat stats = {0};
    u_int len;
    seen s = {0};
    int i, errors = 0;

    s.family = where->family;
    s.port = (u_short)GetCurrentProcessId();
    s.quiet = 1;
    len = make_ping(packet, where, s.port);
    for (i = 0; i < COUNT; i++) {
        if (pcap_sendpacket(sender, packet, (int)len) != 0 && errors++ == 0)
            printf("      packet %d: %s\n", i, pcap_geterr(sender));
    }
    printf("      %d packets in %llu ms, %d errors\n", COUNT, GetTickCount64() - start, errors);
    drain(p, &s);
    pcap_stats(p, &stats);
    /* Windows does not answer all of them if they come this fast. */
    printf("      captured %d requests and %d replies, dropped %u\n", s.requests, s.replies, stats.ps_drop);
    check(errors == 0 && s.requests == COUNT, "many packets in a row are all sent");
    pcap_close(sender);
    pcap_close(p);
}

/* ---- Traffic for somebody else's test ---- */

static volatile LONG g_stop;

static DWORD WINAPI
traffic_thread(void *param)
{
    address at = make_address((const char *)param);
    SOCKET s = listener(&at);
    int done = 0, failed = 0;

    while (!g_stop) {
        if (try_talk(s, &at)) {
            done++;
        } else {
            failed++;
            Sleep(100);
        }
    }
    printf("      %s: %d connections, %d times no port left\n", at.name, done, failed);
    closesocket(s);
    return 0;
}

static DWORD WINAPI
stop_thread(void *param)
{
    char byte;
    DWORD n;

    (void)param;
    (void)ReadFile(GetStdHandle(STD_INPUT_HANDLE), &byte, 1, &n, NULL);
    InterlockedExchange(&g_stop, 1);
    return 0;
}

static int
traffic(void)
{
    pcap_t *p = open_device(DEVICE, NULL), *sender = open_device(DEVICE, "tcp port 1");
    address v4 = make_address("127.0.0.1"), v6 = make_address("::1");
    ULONGLONG end = GetTickCount64() + 120000;
    HANDLE threads[3];
    u_char packet[2][128];
    u_int len[2];
    seen s = {0};
    int rc = 0, sent = 0, errors = 0;

    s.quiet = 1;
    len[0] = make_ping(packet[0], &v4, 1);
    len[1] = make_ping(packet[1], &v6, 1);
    threads[0] = CreateThread(NULL, 0, stop_thread, NULL, 0, NULL);
    threads[1] = CreateThread(NULL, 0, traffic_thread, "127.0.0.1", 0, NULL);
    threads[2] = CreateThread(NULL, 0, traffic_thread, "::1", 0, NULL);
    if (threads[0] == NULL || threads[1] == NULL || threads[2] == NULL)
        die("CreateThread", "failed");
    printf("ready\n");
    fflush(stdout);
    while (!g_stop && rc >= 0 && GetTickCount64() < end) {
        rc = pcap_dispatch(p, 100, on_packet, (u_char *)&s);
        if (pcap_sendpacket(sender, packet[sent % 2], (int)len[sent % 2]) != 0)
            errors++;
        sent++;
    }
    InterlockedExchange(&g_stop, 1);
    WaitForMultipleObjects(2, threads + 1, TRUE, 10000);
    printf("      %d packets captured, %d sent, %d errors, then: %s\n", s.total, sent, errors, (rc < 0) ? pcap_geterr(p) : "told to stop");
    check(rc >= 0 && s.total > 0 && errors == 0, "capturing and sending inside the computer until told to stop");
    pcap_close(sender);
    pcap_close(p);
    return g_failures != 0;
}

int
main(int argc, char **argv)
{
    address where[3];
    int count = 2, i;
    WSADATA wsa;

    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        die("WSAStartup", "failed");
    if (argc == 2 && strcmp(argv[1], "--traffic") == 0)
        return traffic();
    if (argc == 3 && strcmp(argv[1], "--hold") == 0)
        return hold(argv[2]);
    if (argc != 1) {
        printf("usage: looptest [--traffic | --hold <event>]\n");
        return 2;
    }

    test_listed();
    where[0] = make_address("127.0.0.1");
    where[1] = make_address("::1");
    if (own_address(&where[2]))
        count = 3;
    else
        printf("SKIP  the computer's own address (no network)\n");
    for (i = 0; i < count; i++)
        test_capture(&where[i]);
    for (i = 0; i < count; i++) {
        test_syn(&where[i], 1);
        test_syn(&where[i], 0);
        test_ping(&where[i]);
    }
    test_skip_own(&where[0]);
    test_skip_own(&where[1]);
    test_refused();
    if (count == 3)
        test_separate(&where[2]);
    test_reopen(&where[0]);
    test_first_process(&where[0]);
    for (i = 0; i < count; i++)
        test_many(&where[i]);
    printf("%s\n", (g_failures == 0) ? "all tests passed" : "THERE WERE FAILURES");
    return g_failures != 0;
}
