#ifndef MYAPPNETC_NETADDR_H
#define MYAPPNETC_NETADDR_H

#include "util.h"

/* Mirror of Go net/netip Addr / AddrPort / Prefix (numeric forms only, no DNS).
 * family: 4 = IPv4 (bytes[0..3]), 6 = IPv6 (bytes[0..15]). Zone kept for
 * ParseAddr compatibility; packet-derived addresses always have zone "". */
typedef struct {
    int family;          /* 0 = invalid, 4, 6 */
    uint8_t bytes[16];
    char zone[128];
} IpAddr;

typedef struct {
    IpAddr addr;
    uint16_t port;
} AddrPort;

typedef struct {
    IpAddr addr;         /* masked network address */
    int bits;            /* -1 when invalid */
    bool valid;
} IpPrefix;

bool ip_parse(const char *s, IpAddr *out);                 /* Go netip.ParseAddr */
bool ip_parse_v4_strict(const char *s, uint8_t out[4]);
bool addrport_parse(const char *s, AddrPort *out);         /* Go netip.ParseAddrPort */
bool prefix_parse(const char *s, IpPrefix *out);           /* Go netip.ParsePrefix */
void ip_prefix_masked(IpPrefix *p);

bool ip_is_valid(const IpAddr *a);
bool ip_is4(const IpAddr *a);
bool ip_is6(const IpAddr *a);
bool ip_is4in6(const IpAddr *a);
IpAddr ip_unmap(const IpAddr *a);
int ip_bitlen(const IpAddr *a);
bool ip_is_loopback(const IpAddr *a);
bool ip_is_link_local_unicast(const IpAddr *a);
bool ip_is_multicast(const IpAddr *a);
bool ip_is_unspecified(const IpAddr *a);
bool ip_is_global_unicast(const IpAddr *a);
bool ip_equal(const IpAddr *a, const IpAddr *b);           /* includes zone */
bool addrport_equal(const AddrPort *a, const AddrPort *b);
bool prefix_contains(const IpPrefix *p, const IpAddr *a);
void ip_format(const IpAddr *a, char *out, size_t outlen);          /* Go Addr.String */
void addrport_format(const AddrPort *ap, char *out, size_t outlen); /* Go AddrPort.String */
IpAddr ip_from_v4(const uint8_t b[4]);
IpAddr ip_from_v6(const uint8_t b[16]);
AddrPort addrport_make(IpAddr a, uint16_t port);
uint32_t tuple_hash(const AddrPort *local, const AddrPort *remote);

#endif
