#include "divert_routing.h"
#include <stdio.h>
#include <string.h>

#define ROUTER_BUCKETS 8192

typedef struct DirectEntry {
    DivertTuple key;
    uint32_t seq;
    int64_t expires_ms;
    struct DirectEntry *next, *older, *newer;
} DirectEntry;

struct DivertOwnerJob {
    DivertPacket p;          /* p.raw owned copy */
    DivertAddress addr;
    int64_t deadline_ms;
};

/* The queue owns a job; a pending entry only references it. Freeing both lists
 * naively double-frees, so divert_router_free collects every pointer once. */
static void job_free(DivertOwnerJob *job) {
    if (!job) return;
    free(job->p.raw);
    free(job);
}

typedef struct PendingEntry {
    DivertTuple key;
    DivertOwnerJob *job;
    struct PendingEntry *next;
} PendingEntry;

struct DivertRouter {
    CRITICAL_SECTION mu;
    CONDITION_VARIABLE jobs_cond;
    const DivertTargetSet *targets;
    DivertFlowTable *table;
    DivertOwnerFn owner;
    void *owner_ctx;
    DivertInjectFn inject;
    void *inject_ctx;
    DirectEntry *direct_heads[ROUTER_BUCKETS];
    PendingEntry *pending_heads[ROUTER_BUCKETS];
    DirectEntry *oldest, *newest;
    size_t direct_count;
    size_t pending_count;
    DivertOwnerJob **queue;
    size_t queue_cap;
    size_t queue_head, queue_tail, queue_len;
    bool jobs_closed;
    bool stopping;
    int64_t next_sweep_ms;
};

static size_t bucket_of(const DivertTuple *key) {
    return divert_tuple_hash(key) & (ROUTER_BUCKETS - 1);
}

DivertRouter *divert_router_new(const DivertTargetSet *targets, DivertFlowTable *table,
                                DivertOwnerFn owner, void *owner_ctx,
                                DivertInjectFn inject, void *inject_ctx) {
    DivertRouter *r = xmalloc(sizeof(*r));
    memset(r, 0, sizeof(*r));
    InitializeCriticalSection(&r->mu);
    InitializeConditionVariable(&r->jobs_cond);
    r->targets = targets;
    r->table = table;
    r->owner = owner;
    r->owner_ctx = owner_ctx;
    r->inject = inject;
    r->inject_ctx = inject_ctx;
    r->queue_cap = 256;
    r->queue = xmalloc(sizeof(DivertOwnerJob *) * (size_t)r->queue_cap);
    return r;
}

void divert_router_free(DivertRouter *r) {
    if (!r) return;
    /* A job may be referenced by both the queue and a pending entry: collect
     * every live pointer once and free it, then release the bookkeeping. */
    DivertOwnerJob **seen = NULL;
    size_t nseen = 0, capseen = 0;
    if (r->queue_cap > 0) {
        for (size_t i = 0; i < r->queue_len; i++) {
            size_t idx = (r->queue_head + i) % r->queue_cap;
            if (!r->queue[idx]) continue;
            if (nseen == capseen) { capseen = capseen ? capseen * 2 : 16; seen = xrealloc(seen, capseen * sizeof(*seen)); }
            seen[nseen++] = r->queue[idx];
        }
    }
    for (int i = 0; i < ROUTER_BUCKETS; i++) {
        for (PendingEntry *pe = r->pending_heads[i]; pe; pe = pe->next) {
            if (!pe->job) continue;
            bool dup = false;
            for (size_t k = 0; k < nseen; k++) if (seen[k] == pe->job) { dup = true; break; }
            if (dup) continue;
            if (nseen == capseen) { capseen = capseen ? capseen * 2 : 16; seen = xrealloc(seen, capseen * sizeof(*seen)); }
            seen[nseen++] = pe->job;
        }
    }
    for (size_t i = 0; i < nseen; i++) job_free(seen[i]);
    free(seen);
    free(r->queue);
    for (int i = 0; i < ROUTER_BUCKETS; i++) {
        DirectEntry *d = r->direct_heads[i];
        while (d) { DirectEntry *n = d->next; free(d); d = n; }
        PendingEntry *pe = r->pending_heads[i];
        while (pe) {
            PendingEntry *n = pe->next;
            free(pe);
            pe = n;
        }
    }
    DeleteCriticalSection(&r->mu);
    free(r);
}

/* direct map (mu held) */
static DirectEntry *direct_find(DivertRouter *r, const DivertTuple *key) {
    size_t b = bucket_of(key);
    for (DirectEntry *d = r->direct_heads[b]; d; d = d->next)
        if (divert_tuple_equal(&d->key, key)) return d;
    return NULL;
}
static void detach_direct(DivertRouter *r, DirectEntry *d) {
    if (d->older) d->older->newer = d->newer;
    else r->oldest = d->newer;
    if (d->newer) d->newer->older = d->older;
    else r->newest = d->older;
    r->direct_count--;
    free(d);
}
static void direct_put(DivertRouter *r, const DivertTuple *key, uint32_t seq, int64_t expires) {
    DirectEntry *d = direct_find(r, key);
    if (!d) {
        d = xmalloc(sizeof(*d));
        d->key = *key;
        size_t b = bucket_of(key);
        d->next = r->direct_heads[b];
        r->direct_heads[b] = d;
        d->older = r->newest;
        d->newer = NULL;
        if (r->newest) r->newest->newer = d;
        else r->oldest = d;
        r->newest = d;
        r->direct_count++;
    }
    d->seq = seq;
    d->expires_ms = expires;
}
static void direct_del(DivertRouter *r, const DivertTuple *key) {
    size_t b = bucket_of(key);
    DirectEntry **pp = &r->direct_heads[b];
    while (*pp) {
        if (divert_tuple_equal(&(*pp)->key, key)) {
            DirectEntry *dead = *pp;
            *pp = dead->next;
            detach_direct(r, dead);
            return;
        }
        pp = &(*pp)->next;
    }
}

/* pending map (mu held) */
static PendingEntry *pending_find(DivertRouter *r, const DivertTuple *key) {
    size_t b = bucket_of(key);
    for (PendingEntry *e = r->pending_heads[b]; e; e = e->next)
        if (divert_tuple_equal(&e->key, key)) return e;
    return NULL;
}
static void pending_put(DivertRouter *r, const DivertTuple *key, DivertOwnerJob *job) {
    PendingEntry *e = xmalloc(sizeof(*e));
    e->key = *key;
    e->job = job;
    size_t b = bucket_of(key);
    e->next = r->pending_heads[b];
    r->pending_heads[b] = e;
    r->pending_count++;
}
static void pending_del(DivertRouter *r, const DivertTuple *key) {
    size_t b = bucket_of(key);
    PendingEntry **pp = &r->pending_heads[b];
    while (*pp) {
        if (divert_tuple_equal(&(*pp)->key, key)) {
            PendingEntry *dead = *pp;
            *pp = dead->next;
            free(dead);
            r->pending_count--;
            return;
        }
        pp = &(*pp)->next;
    }
}

/* queue (mu held for enqueue; next_job uses cond) */
static void queue_push(DivertRouter *r, DivertOwnerJob *job) {
    if (r->queue_len == r->queue_cap) {
        size_t cap = r->queue_cap * 2;
        DivertOwnerJob **jobs = xmalloc(cap * sizeof(*jobs));
        for (size_t i = 0; i < r->queue_len; ++i)
            jobs[i] = r->queue[(r->queue_head + i) % r->queue_cap];
        free(r->queue);
        r->queue = jobs;
        r->queue_cap = cap;
        r->queue_head = 0;
        r->queue_tail = r->queue_len;
    }
    r->queue[r->queue_tail] = job;
    r->queue_tail = (r->queue_tail + 1) % r->queue_cap;
    r->queue_len++;
    WakeConditionVariable(&r->jobs_cond);
}

DivertOwnerJob *divert_router_next_job(DivertRouter *r) {
    EnterCriticalSection(&r->mu);
    while (r->queue_len == 0 && !r->jobs_closed)
        SleepConditionVariableCS(&r->jobs_cond, &r->mu, INFINITE);
    DivertOwnerJob *job = NULL;
    if (r->queue_len > 0) {
        job = r->queue[r->queue_head];
        r->queue[r->queue_head] = NULL;
        r->queue_head = (r->queue_head + 1) % r->queue_cap;
        r->queue_len--;
    }
    LeaveCriticalSection(&r->mu);
    return job;
}

/* Unknown ownership may affect any application. A known proxy mapping
 * failure never permits direct delivery. A dropped SYN may be retried. */
static void finish_pending(DivertRouter *r, DivertOwnerJob *job, int64_t now, bool direct) {
    pending_del(r, &job->p.key);
    if (!direct) return;
    if (!r->stopping)
        direct_put(r, &job->p.key, job->p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
    r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, false);
}

void divert_router_resolve(DivertRouter *r, DivertOwnerJob *job, DivertLogFn logger, void *ctx) {
    if (!job) return;
    EnterCriticalSection(&r->mu);
    PendingEntry *e = pending_find(r, &job->p.key);
    bool active = e && e->job == job;
    LeaveCriticalSection(&r->mu);
    if (!active) { job_free(job); return; }
    char *route = NULL, *app = NULL;
    char errbuf[1024];
    errbuf[0] = 0;
    int rc = r->owner(r->owner_ctx, &job->p.key, &route, &app, errbuf, sizeof(errbuf));
    EnterCriticalSection(&r->mu);
    int64_t now = now_ms();
    e = pending_find(r, &job->p.key);
    if (!e || e->job != job) {
        LeaveCriticalSection(&r->mu);
        free(route); free(app);
        job_free(job);
        return;
    }
    if (rc != 0) {
        finish_pending(r, job, now, true);
    } else if (!route || !*route) {
        finish_pending(r, job, now, true);
    } else if (divert_flow_add_route(r->table, &job->p, route, app, errbuf, sizeof(errbuf))) {
        finish_pending(r, job, now, false);
    } else {
        pending_del(r, &job->p.key);
        bool mapped, drop;
        divert_flow_rewrite(r->table, &job->p, &mapped, &drop);
        if (mapped && !drop) r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, true);
    }
    LeaveCriticalSection(&r->mu);
    const DivertTuple *key = &job->p.key;
    bool dns = key->remote.port == 53;
    if (logger && rc != 0) {
        char local[160], remote[160], line[2048];
        addrport_format(&key->local, local, sizeof(local));
        addrport_format(&key->remote, remote, sizeof(remote));
        snprintf(line, sizeof(line), "TCP%s %s → %s，按直连处理：进程查询失败 %s",
                 dns ? " DNS(53)" : "", local, remote, errbuf);
        logger(ctx, line);
    }
    free(route); free(app);
    job_free(job);
}

void divert_router_process(DivertRouter *r, uint8_t *raw, size_t len, DivertAddress *addr) {
    DivertPacket p;
    if (!divert_packet_parse(&p, raw, len)) {
        r->inject(r->inject_ctx, raw, len, addr, false);
        return;
    }
    EnterCriticalSection(&r->mu);
    bool mapped, drop;
    divert_flow_rewrite(r->table, &p, &mapped, &drop);
    if (mapped) {
        if (!drop) r->inject(r->inject_ctx, raw, len, addr, true);
        LeaveCriticalSection(&r->mu);
        return;
    }
    int64_t now = now_ms();
    if (r->stopping || divert_dns_destination(&p.key.remote)) {
        r->inject(r->inject_ctx, raw, len, addr, false);
        LeaveCriticalSection(&r->mu);
        return;
    }
    bool syn = p.syn && !p.ack;
    DirectEntry *d = direct_find(r, &p.key);
    if (d) {
        if (now < d->expires_ms && (!syn || d->seq == p.seq)) {
            d->expires_ms = now + DIVERT_DIRECT_IDLE_TIMEOUT_MS;
            r->inject(r->inject_ctx, raw, len, addr, false);
            LeaveCriticalSection(&r->mu);
            return;
        }
        direct_del(r, &p.key);
    }
    PendingEntry *pe = pending_find(r, &p.key);
    if (pe) {
        DivertOwnerJob *job = pe->job;
        if (syn && p.seq == job->p.seq) {
            LeaveCriticalSection(&r->mu);
            return; /* retain one SYN until decision/deadline */
        }
        if (!syn) {
            if (p.rst) pending_del(r, &p.key);
            LeaveCriticalSection(&r->mu);
            return;
        }
        pending_del(r, &p.key); /* tuple reuse with different seq */
    }
    if (!syn || !ip_is_global_unicast(&p.key.remote.addr) || ip_is_loopback(&p.key.remote.addr) ||
        ip_is_link_local_unicast(&p.key.remote.addr) ||
        !divert_target_set_matches(r->targets, &p.key.remote)) {
        r->inject(r->inject_ctx, raw, len, addr, false);
        LeaveCriticalSection(&r->mu);
        return;
    }
    if (addr->Flags & DIVERT_IMPOSTOR_FLAG) {
        direct_put(r, &p.key, p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
        r->inject(r->inject_ctx, raw, len, addr, false);
        LeaveCriticalSection(&r->mu);
        return;
    }
    DivertOwnerJob *job = xmalloc(sizeof(*job));
    memset(job, 0, sizeof(*job));
    job->p.raw = xmalloc(len);
    memcpy(job->p.raw, raw, len);
    job->p.raw_len = len;
    DivertPacket copy;
    if (!divert_packet_parse(&copy, job->p.raw, len)) {
        /* copy of a just-parsed packet cannot fail; be safe */
        free(job->p.raw);
        free(job);
        r->inject(r->inject_ctx, raw, len, addr, false);
        LeaveCriticalSection(&r->mu);
        return;
    }
    job->p = copy;
    job->addr = *addr;
    job->deadline_ms = now + DIVERT_OWNER_LOOKUP_TIMEOUT_MS;
    pending_put(r, &p.key, job);
    queue_push(r, job);
    LeaveCriticalSection(&r->mu);
}

void divert_router_expire(DivertRouter *r, int64_t now, DivertLogFn logger, void *logger_ctx) {
    EnterCriticalSection(&r->mu);
    DivertOwnerJob **jobs = NULL;
    size_t nj = 0, capj = 0;
    for (int i = 0; r->pending_count && i < ROUTER_BUCKETS; i++)
        for (PendingEntry *e = r->pending_heads[i]; e; e = e->next)
            if (now >= e->job->deadline_ms) {
                if (nj == capj) { capj = capj ? capj * 2 : 16; jobs = xrealloc(jobs, capj * sizeof(*jobs)); }
                jobs[nj++] = e->job;
            }
    /* Workers may free expired jobs as soon as we unlock. */
    DivertTuple *expired = logger && nj ? xmalloc(nj * sizeof(*expired)) : NULL;
    for (size_t i = 0; i < nj; i++) {
        if (expired) expired[i] = jobs[i]->p.key;
        finish_pending(r, jobs[i], now, true);
    }
    free(jobs);
    if (now >= r->next_sweep_ms) {
        for (int i = 0; i < ROUTER_BUCKETS; i++) {
            DirectEntry **pp = &r->direct_heads[i];
            while (*pp) {
                if (now >= (*pp)->expires_ms) {
                    DirectEntry *dead = *pp;
                    *pp = dead->next;
                    detach_direct(r, dead);
                } else pp = &(*pp)->next;
            }
        }
        r->next_sweep_ms = now + 60 * 1000;
    }
    LeaveCriticalSection(&r->mu);
    if (expired) {
        for (size_t i = 0; i < nj; i++) {
            char local[160], remote[160], line[512];
            addrport_format(&expired[i].local, local, sizeof(local));
            addrport_format(&expired[i].remote, remote, sizeof(remote));
            snprintf(line, sizeof(line), "TCP%s 进程查询超时（限时 %d ms），按直连处理：%s → %s",
                     expired[i].remote.port == 53 ? " DNS(53)" : "",
                     DIVERT_OWNER_LOOKUP_TIMEOUT_MS, local, remote);
            logger(logger_ctx, line);
        }
        free(expired);
    }
}

void divert_router_stop(DivertRouter *r) {
    EnterCriticalSection(&r->mu);
    if (r->stopping) {
        LeaveCriticalSection(&r->mu);
        return;
    }
    r->stopping = true;
    int64_t now = now_ms();
    DivertOwnerJob **jobs = NULL;
    size_t nj = 0, capj = 0;
    for (int i = 0; r->pending_count && i < ROUTER_BUCKETS; i++)
        for (PendingEntry *e = r->pending_heads[i]; e; e = e->next) {
            if (nj == capj) { capj = capj ? capj * 2 : 16; jobs = xrealloc(jobs, capj * sizeof(*jobs)); }
            jobs[nj++] = e->job;
        }
    for (size_t i = 0; i < nj; i++) finish_pending(r, jobs[i], now, true);
    free(jobs);
    r->jobs_closed = true;
    WakeAllConditionVariable(&r->jobs_cond);
    LeaveCriticalSection(&r->mu);
}
