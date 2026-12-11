#ifndef MYAPPNETC_DIVERT_TARGETS_H
#define MYAPPNETC_DIVERT_TARGETS_H

#include "divert.h"

typedef struct {
    uint16_t first, last;
} DivertPortRange;

typedef struct {
    IpPrefix *ips;
    size_t nips;
    DivertPortRange *ports;
    size_t nports;
} DivertCompiledRule;

typedef struct {
    DivertCompiledRule *rules;
    size_t nrules;
    char *filter; /* WinDivert filter expression fragment (target part) */
} DivertTargetSet;

int divert_compile_targets(const DivertTargetRule *rules, size_t nrules,
                           DivertTargetSet *out, char *err, size_t errlen);
void divert_target_set_free(DivertTargetSet *s);
bool divert_target_set_matches(const DivertTargetSet *s, const AddrPort *target);

/* Full WinDivert filter: outbound and tcp and !loopback and ((%s) or tcp.SrcPort == %d) */
char *divert_packet_filter(const DivertTargetSet *s, uint16_t relay_port);

#endif
