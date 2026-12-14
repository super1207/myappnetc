#ifndef MYAPPNETC_DIVERT_FLOWS_H
#define MYAPPNETC_DIVERT_FLOWS_H

#include "divert.h"
#include "divert_packet.h"
#include "sockutil.h"

#define DIVERT_RETAIN_CLOSED_MS (2 * 60 * 1000)

typedef struct DivertFlow DivertFlow;
typedef struct DivertFlowTable DivertFlowTable;

DivertFlowTable *divert_flow_table_new(uint16_t relay_port, int limit);
void divert_flow_table_free(DivertFlowTable *t);

int divert_flow_add_route(DivertFlowTable *t, const DivertPacket *p, const char *route, const char *app,
                          char *err, size_t errlen);
/* rewrite endpoints in p->raw; returns mapped/drop via out params */
void divert_flow_rewrite(DivertFlowTable *t, DivertPacket *p, bool *mapped, bool *drop);
DivertFlow *divert_flow_claim(DivertFlowTable *t, SOCKET conn, const AddrPort *local, const AddrPort *remote);
void divert_flow_release(DivertFlowTable *t, DivertFlow *f);
void divert_flow_expire(DivertFlowTable *t, int64_t now_ms_value);
void divert_flow_stop(DivertFlowTable *t);
/* Pending and active connections, excluding retained closed mappings. */
uint64_t divert_flow_take_reclaimed(DivertFlowTable *t);
size_t divert_flow_count(DivertFlowTable *t);
const char *divert_flow_app(DivertFlow *f);
const char *divert_flow_route(DivertFlow *f);
DivertTuple divert_flow_original(DivertFlow *f);

#endif
