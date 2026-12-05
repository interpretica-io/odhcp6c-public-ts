/* SPDX-License-Identifier: Apache-2.0
 * Copyright (C) 2026 Interpretica Unipessoal Lda
 *
 * rogue_dhcpv6 - test equipment: a hostile DHCPv6 server for odhcp6c tests.
 *
 * odhcp6c is a DHCPv6/RA *client*; to exercise its reply parser we must stand
 * in for the server it talks to. This helper binds [::]:547 on the given
 * interface, joins All_DHCP_Relay_Agents_and_Servers (ff02::1:2), answers the
 * client's SOLICIT with an ADVERTISE and its REQUEST/RENEW/REBIND with a
 * REPLY, and injects, per the named scenario, the malformed or adversarial
 * option the test is about.
 *
 * It is driven as a tapi_job and prints exactly one machine-readable line per
 * event to stdout, which the suite parses in lib/ (see docs/decisions.md):
 *    ROGUE recv type=<n> xid=<hex> echoed_pd=<pfx|->
 *    ROGUE observed=rejected-prefix-rerequested prefix=<pfx>
 *    ROGUE sent type=<n> len=<n>
 *    ROGUE ready / ROGUE idle-timeout
 *
 * It never forges a real deployment: it runs only on the suite's private veth
 * and serves only the client under test. Usage: rogue_dhcpv6 <iface> <scenario>
 */
#include <arpa/inet.h>
#include <net/if.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

enum { SOLICIT = 1, ADVERTISE = 2, REQUEST = 3, CONFIRM = 4, RENEW = 5,
       REBIND = 6, REPLY = 7, RELEASE = 8, INFOREQ = 11 };
enum { D6O_CLIENTID = 1, D6O_SERVERID = 2, D6O_IA_NA = 3, D6O_IAADDR = 5,
       D6O_STATUS = 13, D6O_DNS = 23, D6O_DNS_SEARCH = 24, D6O_AFTR = 64,
       D6O_IA_PD = 25, D6O_IAPREFIX = 26, D6O_PD_EXCLUDE = 67,
       D6O_S46_MAPE = 94, D6O_S46_RULE = 89, D6O_CAPTIVE = 103 };

static const uint8_t SERVERDUID[] = { 0,3,0,1, 0,0,0xde,0xad,0xbe,0xef };

/* --- a growable byte buffer ------------------------------------------- */
typedef struct { uint8_t b[9000]; size_t n; } buf_t;
static void put(buf_t *o, const void *p, size_t l)
{ if (o->n + l <= sizeof(o->b)) { memcpy(&o->b[o->n], p, l); o->n += l; } }
static void put_opt(buf_t *o, uint16_t code, const void *d, size_t l)
{ uint8_t h[4] = { code>>8, code&0xff, l>>8, l&0xff }; put(o, h, 4); put(o, d, l); }
static void put_u16(buf_t *o, uint16_t v) { uint8_t t[2]={v>>8,v&0xff}; put(o,t,2); }
static void put_u32(buf_t *o, uint32_t v)
{ uint8_t t[4]={v>>24,v>>16,v>>8,v}; put(o,t,4); }

static void in6(const char *s, uint8_t out[16]) { inet_pton(AF_INET6, s, out); }

/* IA Address option body (RFC 8415 21.6) + optional sub-options */
static void ia_addr(buf_t *o, const char *addr, uint32_t pref, uint32_t valid,
                    const uint8_t *sub, size_t subl)
{
    buf_t body = {0}; uint8_t a[16]; in6(addr, a);
    put(&body, a, 16); put_u32(&body, pref); put_u32(&body, valid);
    put(&body, sub, subl);
    put_opt(o, D6O_IAADDR, body.b, body.n);
}

/* IA Prefix option body (RFC 8415 21.22) + optional sub-options */
static void ia_prefix(buf_t *o, uint8_t plen, const char *pfx, uint32_t pref,
                      uint32_t valid, const uint8_t *sub, size_t subl)
{
    buf_t body = {0}; uint8_t a[16]; in6(pfx, a);
    put_u32(&body, pref); put_u32(&body, valid);
    put(&body, &plen, 1); put(&body, a, 16);
    put(&body, sub, subl);
    put_opt(o, D6O_IAPREFIX, body.b, body.n);
}

static void ia_na(buf_t *o, uint32_t iaid, const uint8_t *inner, size_t l)
{
    buf_t body = {0};
    put_u32(&body, iaid); put_u32(&body, 300); put_u32(&body, 500);
    put(&body, inner, l);
    put_opt(o, D6O_IA_NA, body.b, body.n);
}
static void ia_pd(buf_t *o, uint32_t iaid, const uint8_t *inner, size_t l)
{
    buf_t body = {0};
    put_u32(&body, iaid); put_u32(&body, 300); put_u32(&body, 500);
    put(&body, inner, l);
    put_opt(o, D6O_IA_PD, body.b, body.n);
}

/* walk options; return pointer+len of the first with @code, or NULL */
static const uint8_t *find_opt(const uint8_t *p, size_t n, uint16_t code,
                               size_t *olen)
{
    for (size_t i = 0; i + 4 <= n; ) {
        uint16_t c = (p[i]<<8)|p[i+1], l = (p[i+2]<<8)|p[i+3];
        if (i + 4 + l > n) break;
        if (c == code) { *olen = l; return &p[i+4]; }
        i += 4 + l;
    }
    return NULL;
}

/* does the client's own message list an IA_PD prefix matching @want? */
static bool echoes_prefix(const uint8_t *p, size_t n, const char *want,
                          char *seen, size_t seenlen)
{
    size_t il; const uint8_t *ia = find_opt(p, n, D6O_IA_PD, &il);
    seen[0] = '-'; seen[1] = 0;
    if (ia == NULL || il < 12) return false;
    size_t pl; const uint8_t *px = find_opt(ia + 12, il - 12, D6O_IAPREFIX, &pl);
    if (px == NULL || pl < 25) return false;
    char a[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, px + 9, a, sizeof(a));
    snprintf(seen, seenlen, "%s/%u", a, px[8]);
    uint8_t w[16], g[16]; in6(want, w); memcpy(g, px + 9, 16);
    return memcmp(w, g, 16) == 0;
}

static const char *SCEN;
#define IS(s) (strcmp(SCEN, s) == 0)

/* The rejected-prefix the F1 scenario offers and watches for. */
#define REJECTED_PFX "2001:db8:dead::"

static size_t build_reply(uint8_t mtype, const uint8_t xid[3],
                          const uint8_t *cid, size_t cidl,
                          uint32_t na_iaid, bool have_pd, uint32_t pd_iaid,
                          uint8_t *out)
{
    buf_t m = {0};
    put(&m, &mtype, 1); put(&m, xid, 3);
    put_opt(&m, D6O_SERVERID, SERVERDUID, sizeof(SERVERDUID));
    put_opt(&m, D6O_CLIENTID, cid, cidl);

    /* default well-formed IA_NA address and IA_PD prefix */
    buf_t na = {0}, pd = {0};
    ia_addr(&na, "2001:db8:1::1000", 600, 1200, NULL, 0);
    ia_prefix(&pd, 56, "2001:db8:aa00::", 600, 1200, NULL, 0);
    buf_t extra = {0};

    if (IS("pd_status_install")) {
        /* IA_PREFIX carrying an error Status Code (NoPrefixAvail=6) AND a
         * well-formed prefix. RFC 8415 21.13: the client must NOT install it.
         * The F1 bug installs it anyway and re-requests it. */
        buf_t st = {0}; put_u16(&st, 6); put(&st, "no prefix", 9);
        buf_t sub = {0}; put_opt(&sub, D6O_STATUS, st.b, st.n);
        pd.n = 0; ia_prefix(&pd, 56, REJECTED_PFX, 600, 1200, sub.b, sub.n);
    } else if (IS("pd_exclude_trunc")) {
        buf_t sub = {0}; uint8_t ex = 64; put_opt(&sub, D6O_PD_EXCLUDE, &ex, 1);
        pd.n = 0; ia_prefix(&pd, 56, "2001:db8:aa00::", 600, 1200, sub.b, sub.n);
    } else if (IS("status_huge")) {
        static uint8_t big[2002]; big[0]=0; big[1]=0;
        memset(big+2, 'A', 2000);
        buf_t s2 = {0}; put_opt(&s2, D6O_STATUS, big, 2002);
        buf_t na2 = {0}; put(&na2, s2.b, s2.n);
        ia_addr(&na2, "2001:db8:1::1000", 600, 1200, NULL, 0);
        na = na2;
    } else if (IS("dns_odd")) {
        uint8_t j[14]; memset(j, 0x20, 14); put_opt(&extra, D6O_DNS, j, 14);
    } else if (IS("dns_search_junk")) {
        uint8_t j[43]; j[0]=0xc0; j[1]=0x00; j[2]=0x3f; memset(j+3,'A',40);
        put_opt(&extra, D6O_DNS_SEARCH, j, sizeof(j));
    } else if (IS("iaaddr_trunc")) {
        uint8_t z[10] = {0}; na.n = 0; put_opt(&na, D6O_IAADDR, z, sizeof(z));
    } else if (IS("captive_short")) {
        put_opt(&extra, D6O_CAPTIVE, "x", 1);
    } else if (IS("many_dns")) {
        uint8_t a[16]; in6("2001:db8::53", a);
        for (int k = 0; k < 200; k++) put_opt(&extra, D6O_DNS, a, 16);
    }

    ia_na(&m, na_iaid ? na_iaid : 1, na.b, na.n);
    if (have_pd) ia_pd(&m, pd_iaid, pd.b, pd.n);
    put(&m, extra.b, extra.n);
    memcpy(out, m.b, m.n);
    return m.n;
}

int main(int argc, char **argv)
{
    if (argc < 3) { fprintf(stderr, "usage: %s <iface> <scenario>\n", argv[0]); return 2; }
    const char *iface = argv[1]; SCEN = argv[2];
    unsigned idx = if_nametoindex(iface);
    if (idx == 0) { perror("if_nametoindex"); return 1; }

    int s = socket(AF_INET6, SOCK_DGRAM, 0);
    int on = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, &on, sizeof(on));
    struct sockaddr_in6 b = { .sin6_family = AF_INET6, .sin6_port = htons(547) };
    b.sin6_scope_id = idx;
    if (bind(s, (struct sockaddr *)&b, sizeof(b)) < 0) { perror("bind"); return 1; }
    struct ipv6_mreq mr = { .ipv6mr_interface = idx };
    in6("ff02::1:2", mr.ipv6mr_multiaddr.s6_addr);
    if (setsockopt(s, IPPROTO_IPV6, IPV6_JOIN_GROUP, &mr, sizeof(mr)) < 0)
        perror("join");

    struct timeval tv = { .tv_sec = 30 };
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    printf("ROGUE ready iface=%s scenario=%s\n", iface, SCEN); fflush(stdout);

    for (;;) {
        uint8_t in[9000];
        struct sockaddr_in6 from; socklen_t fl = sizeof(from);
        ssize_t n = recvfrom(s, in, sizeof(in), 0, (struct sockaddr *)&from, &fl);
        if (n < 4) { printf("ROGUE idle-timeout\n"); fflush(stdout); return 0; }

        uint8_t mtype = in[0];
        const uint8_t *opts = in + 4; size_t ol = (size_t)n - 4;
        size_t l; const uint8_t *cid = find_opt(opts, ol, D6O_CLIENTID, &l);
        static uint8_t cbuf[128]; size_t cidl = 0;
        if (cid && l <= sizeof(cbuf)) { memcpy(cbuf, cid, l); cidl = l; }
        size_t nal; const uint8_t *na = find_opt(opts, ol, D6O_IA_NA, &nal);
        uint32_t na_iaid = (na && nal >= 4) ?
            (na[0]<<24|na[1]<<16|na[2]<<8|na[3]) : 1;
        size_t pdl; const uint8_t *pd = find_opt(opts, ol, D6O_IA_PD, &pdl);
        bool have_pd = pd != NULL;
        uint32_t pd_iaid = (pd && pdl >= 4) ?
            (pd[0]<<24|pd[1]<<16|pd[2]<<8|pd[3]) : 1;

        char seen[64];
        bool rr = echoes_prefix(opts, ol, REJECTED_PFX, seen, sizeof(seen));
        printf("ROGUE recv type=%d xid=%02x%02x%02x echoed_pd=%s\n",
               mtype, in[1], in[2], in[3], seen); fflush(stdout);
        if (rr) {
            printf("ROGUE observed=rejected-prefix-rerequested prefix=%s\n", seen);
            fflush(stdout);
        }

        /* F3: a SOLICIT is always sent with an empty STATE_IA_NA, so its
         * IA_NA body must be exactly the 12-byte IA header (iaid+t1+t2) with
         * no IA Address sub-option. A longer body means the client shipped
         * uninitialised stack bytes (dhcpv6_send sized the option from
         * sizeof(the VLA) instead of the entry count). */
        if (mtype == SOLICIT && na && nal > 12) {
            printf("ROGUE observed=iana-solicit-nonempty tail=%zu hex=", nal - 12);
            for (size_t k = 12; k < nal && k < 12 + 28; ++k)
                printf("%02x", na[k]);
            printf("\n"); fflush(stdout);
        }

        uint8_t out[9000]; size_t rl = 0;
        if (mtype == SOLICIT)
            rl = build_reply(ADVERTISE, in + 1, cbuf, cidl, na_iaid, have_pd, pd_iaid, out);
        else if (mtype == REQUEST || mtype == RENEW || mtype == REBIND ||
                 mtype == CONFIRM || mtype == INFOREQ)
            rl = build_reply(REPLY, in + 1, cbuf, cidl, na_iaid, have_pd, pd_iaid, out);
        else
            continue;

        from.sin6_port = htons(546);
        if (sendto(s, out, rl, 0, (struct sockaddr *)&from, fl) > 0) {
            printf("ROGUE sent type=%d len=%zu\n", out[0], rl); fflush(stdout);
        }
    }
}
