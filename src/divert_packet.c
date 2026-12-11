#include "divert_packet.h"
#include <string.h>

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
