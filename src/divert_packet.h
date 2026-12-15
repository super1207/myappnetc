#ifndef MYAPPNETC_DIVERT_PACKET_H
#define MYAPPNETC_DIVERT_PACKET_H

#include "util.h"
#include "netaddr.h"

/* WinDivert 2.2 WINDIVERT_ADDRESS (80 bytes; runtime layout checked in divert_driver.c). */
typedef struct {
    int64_t Timestamp;
    uint32_t Flags;
    uint32_t Reserved;
    uint8_t Data[64];
} DivertAddress;

#define DIVERT_OUTBOUND_FLAG (1u << 17)
#define DIVERT_IMPOSTOR_FLAG (1u << 19)

typedef struct {
    AddrPort local;
    AddrPort remote;
} DivertTuple;

typedef struct {
    uint8_t *raw;       /* borrowed buffer (packet bytes) */
    size_t raw_len;
    DivertTuple key;
    int tcp;            /* offset of TCP header */
    int src;            /* offset of source address */
    int dst;            /* offset of destination address */
    int width;          /* 4 or 16 */
    bool syn, ack, rst;
    uint32_t seq;
} DivertPacket;

bool divert_packet_parse(DivertPacket *p, uint8_t *raw, size_t len);
bool divert_dns_destination(const AddrPort *remote);
void divert_packet_reflect(DivertPacket *p, const AddrPort *src, const AddrPort *dst);
bool divert_tuple_equal(const DivertTuple *a, const DivertTuple *b);
uint32_t divert_tuple_hash(const DivertTuple *t);

#endif
