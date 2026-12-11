#ifndef MYAPPNETC_DIVERT_ROUTING_H
#define MYAPPNETC_DIVERT_ROUTING_H

#include "divert.h"
#include "divert_packet.h"
#include "divert_flows.h"
#include "divert_targets.h"

/* owner lookup: returns route name (caller owns the string, may be NULL for
 * "no interception") or err filled; -1 on lookup failure. */
typedef int (*DivertOwnerFn)(void *ctx, const DivertTuple *key, char **route_out,
                             char *err, size_t errlen);
typedef void (*DivertInjectFn)(void *ctx, uint8_t *raw, size_t len, DivertAddress *addr, bool modified);

typedef struct DivertRouter DivertRouter;

#define DIVERT_OWNER_LOOKUP_TIMEOUT_MS 50
#define DIVERT_DIRECT_IDLE_TIMEOUT_MS (10 * 60 * 1000)
#define DIVERT_DECISION_LIMIT 65536

DivertRouter *divert_router_new(const DivertTargetSet *targets, DivertFlowTable *table,
                                DivertOwnerFn owner, void *owner_ctx,
                                DivertInjectFn inject, void *inject_ctx);
void divert_router_free(DivertRouter *r);
void divert_router_process(DivertRouter *r, uint8_t *raw, size_t len, DivertAddress *addr);
void divert_router_expire(DivertRouter *r, int64_t now_ms_value);
void divert_router_stop(DivertRouter *r);
void divert_router_take_fallbacks(DivertRouter *r, uint64_t out5[5]);

/* Worker support (run loop owns threads; tests drive manually).
 * Pop returns job handle or NULL when queue closed+empty. */
typedef struct DivertOwnerJob DivertOwnerJob;
DivertOwnerJob *divert_router_next_job(DivertRouter *r); /* blocks */
void divert_router_resolve(DivertRouter *r, DivertOwnerJob *job);
size_t divert_router_pending_count(DivertRouter *r);
size_t divert_router_direct_count(DivertRouter *r);
size_t divert_router_queued(DivertRouter *r);
void divert_router_set_limit(DivertRouter *r, int limit); /* tests */
void divert_router_set_queue_capacity(DivertRouter *r, int cap); /* tests (before use) */
bool divert_router_is_bypass(DivertRouter *r);
int64_t divert_job_deadline(DivertOwnerJob *job);

#endif
