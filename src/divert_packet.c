#include "divert_packet.h"
#include <string.h>

// Only known resolver addresses bypass the proxy on shared HTTPS port 443.
static const char *const resolvers[] = {
    "223.5.5.5",
    "223.6.6.6",
    "119.29.29.29",
    "182.254.118.118",
    "180.184.1.1",
    "180.184.2.2",
    "180.76.76.76",
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "149.112.112.112",
    "2400:3200::1",
    "2400:3200:b200::1",
    "2001:4860:4860::8888",
    "2001:4860:4860::8844",
    "2606:4700:4700::1111",
    "2606:4700:4700::1001",
    "2620:fe::fe",
    "2620:fe::9"
};
static IpAddr resolver_ips[sizeof(resolvers)/sizeof(resolvers[0])];
static BOOL CALLBACK init_resolvers(PINIT_ONCE once, PVOID param, PVOID *ctx) {
    (void)once; (void)param; (void)ctx;
    for (size_t i = 0; i < sizeof(resolvers)/sizeof(resolvers[0]); ++i)
        ip_parse(resolvers[i], &resolver_ips[i]);
    return TRUE;
}

bool divert_dns_destination(const AddrPort *remote) {
    static INIT_ONCE once = INIT_ONCE_STATIC_INIT;
    switch (remote->port) {
    case 53: case 853: case 5353: case 5355:
        return true;
    case 443:
        InitOnceExecuteOnce(&once, init_resolvers, NULL, NULL);
        for (size_t i = 0; i < sizeof(resolvers)/sizeof(resolvers[0]); ++i)
            if (ip_equal(&remote->addr, &resolver_ips[i])) return true;
        break;
    }
    return false;
}

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static void put_be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

/* Only complete TCP packets are rewritten (see packet.go). */
bool divert_packet_parse(DivertPacket *p, uint8_t *raw, size_t len) {
    memset(p, 0, sizeof(*p));
    if (len < 20) return false;
    p->raw = raw;
    p->raw_len = len;
    switch (raw[0] >> 4) {
    case 4: {
        int n = be16(raw + 2);
        int h = (raw[0] & 15) * 4;
        if (n != (int)len || h < 20 || h > n || raw[9] != 6 || (be16(raw + 6) & 0x3FFF) != 0)
            return false;
        p->tcp = h;
        p->src = 12;
        p->dst = 16;
        p->width = 4;
        break;
    }
    case 6: {
        if (len < 40 || be16(raw + 4) + 40 != len) return false;
        p->src = 8;
        p->dst = 24;
        p->width = 16;
        p->tcp = 40;
        int next = raw[6];
        while (next != 6) {
            if (next != 0 && next != 60) return false;
            if (p->tcp + 2 > (int)len) return false;
            int n = (raw[p->tcp + 1] + 1) * 8;
            next = raw[p->tcp];
            p->tcp += n;
            if (p->tcp > (int)len) return false;
        }
        break;
    }
    default:
        return false;
    }
    if (p->tcp + 20 > (int)len) return false;
    int h = (raw[p->tcp + 12] >> 4) * 4;
    if (h < 20 || p->tcp + h > (int)len) return false;
    IpAddr l, r;
    if (p->width == 4) { l = ip_from_v4(raw + p->src); r = ip_from_v4(raw + p->dst); }
    else { l = ip_from_v6(raw + p->src); r = ip_from_v6(raw + p->dst); }
    p->key.local = addrport_make(l, be16(raw + p->tcp));
    p->key.remote = addrport_make(r, be16(raw + p->tcp + 2));
    uint8_t flags = raw[p->tcp + 13];
    p->syn = (flags & 2) != 0;
    p->ack = (flags & 16) != 0;
    p->rst = (flags & 4) != 0;
    p->seq = be32(raw + p->tcp + 4);
    return true;
}

void divert_packet_reflect(DivertPacket *p, const AddrPort *src, const AddrPort *dst) {
    memcpy(p->raw + p->src, src->addr.family == 6 ? src->addr.bytes : src->addr.bytes, (size_t)p->width);
    memcpy(p->raw + p->dst, dst->addr.bytes, (size_t)p->width);
    put_be16(p->raw + p->tcp, src->port);
    put_be16(p->raw + p->tcp + 2, dst->port);
}

bool divert_tuple_equal(const DivertTuple *a, const DivertTuple *b) {
    return addrport_equal(&a->local, &b->local) && addrport_equal(&a->remote, &b->remote);
}
uint32_t divert_tuple_hash(const DivertTuple *t) {
    return tuple_hash(&t->local, &t->remote);
}
