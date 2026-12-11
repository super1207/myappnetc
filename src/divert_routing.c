#include "divert_routing.h"
#include <string.h>

#define ROUTER_BUCKETS 8192

typedef struct DirectEntry {
    DivertTuple key;
    uint32_t seq;
    int64_t expires_ms;
    struct DirectEntry *next;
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
    size_t direct_count;
    size_t pending_count;
    DivertOwnerJob **queue;
    int queue_cap;
    int queue_head, queue_tail, queue_len;
    bool jobs_closed;
    int limit;
    bool stopping, bypass;
    int64_t next_sweep_ms;
    uint64_t fallbacks[5];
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
    r->limit = DIVERT_DECISION_LIMIT;
    return r;
}

void divert_router_free(DivertRouter *r) {
    if (!r) return;
    /* A job may be referenced by both the queue and a pending entry: collect
     * every live pointer once and free it, then release the bookkeeping. */
    DivertOwnerJob **seen = NULL;
    size_t nseen = 0, capseen = 0;
    if (r->queue_cap > 0) {
        for (int i = 0; i < r->queue_len; i++) {
            int idx = (r->queue_head + i) % r->queue_cap;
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
static void direct_put(DivertRouter *r, const DivertTuple *key, uint32_t seq, int64_t expires) {
    DirectEntry *d = direct_find(r, key);
    if (!d) {
        d = xmalloc(sizeof(*d));
        d->key = *key;
        size_t b = bucket_of(key);
        d->next = r->direct_heads[b];
        r->direct_heads[b] = d;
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
            free(dead);
            r->direct_count--;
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
static bool queue_try_push(DivertRouter *r, DivertOwnerJob *job) {
    if (r->queue_cap <= 0 || r->queue_len >= r->queue_cap) return false;
    r->queue[r->queue_tail] = job;
    r->queue_tail = (r->queue_tail + 1) % r->queue_cap;
    r->queue_len++;
    WakeConditionVariable(&r->jobs_cond);
    return true;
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

void divert_router_resolve(DivertRouter *r, DivertOwnerJob *job) {
    if (!job) return;
    EnterCriticalSection(&r->mu);
    PendingEntry *e = pending_find(r, &job->p.key);
    bool active = e && e->job == job;
    LeaveCriticalSection(&r->mu);
    if (!active) { job_free(job); return; }
    char *route = NULL;
    char errbuf[1024];
    errbuf[0] = 0;
    int rc = r->owner(r->owner_ctx, &job->p.key, &route, errbuf, sizeof(errbuf));
    EnterCriticalSection(&r->mu);
    int64_t now = now_ms();
    e = pending_find(r, &job->p.key);
    if (!e || e->job != job) {
        LeaveCriticalSection(&r->mu);
        free(route);
        job_free(job);
        return;
    }
    if (rc != 0) {
        r->fallbacks[0]++;
        pending_del(r, &job->p.key);
        if (!r->bypass && !r->stopping)
            direct_put(r, &job->p.key, job->p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
        r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, false);
        LeaveCriticalSection(&r->mu);
        free(route);
        job_free(job);
        return;
    }
    if (now >= job->deadline_ms) {
        r->fallbacks[2]++;
        pending_del(r, &job->p.key);
        if (!r->bypass && !r->stopping)
            direct_put(r, &job->p.key, job->p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
        r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, false);
        LeaveCriticalSection(&r->mu);
        free(route);
        job_free(job);
        return;
    }
    if (!route || !*route) {
        pending_del(r, &job->p.key);
        if (!r->bypass && !r->stopping)
            direct_put(r, &job->p.key, job->p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
        r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, false);
        LeaveCriticalSection(&r->mu);
        free(route);
        job_free(job);
        return;
    }
    char add_err[512];
    /* divert_flow_add_route copies the route string into the flow */
    if (divert_flow_add_route(r->table, &job->p, route, add_err, sizeof(add_err)) != 0) {
        r->fallbacks[3]++;
        pending_del(r, &job->p.key);
        if (!r->bypass && !r->stopping)
            direct_put(r, &job->p.key, job->p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
        r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, false);
        LeaveCriticalSection(&r->mu);
        free(route);
        job_free(job);
        return;
    }
    pending_del(r, &job->p.key);
    bool mapped, drop;
    divert_flow_rewrite(r->table, &job->p, &mapped, &drop);
    if (!drop)
        r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, mapped);
    LeaveCriticalSection(&r->mu);
    free(route);
    job_free(job);
}

/* release: mu held. Injects the held SYN directly. Job ownership stays with queue. */
static void router_release_locked(DivertRouter *r, DivertOwnerJob *job, int64_t now) {
    pending_del(r, &job->p.key);
    if (!r->bypass && !r->stopping)
        direct_put(r, &job->p.key, job->p.seq, now + DIVERT_DIRECT_IDLE_TIMEOUT_MS);
    r->inject(r->inject_ctx, job->p.raw, job->p.raw_len, &job->addr, false);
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
    if (r->stopping || r->bypass) {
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
            router_release_locked(r, job, now);
            r->inject(r->inject_ctx, raw, len, addr, false);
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
    if ((int)(r->direct_count + r->pending_count) >= r->limit) {
        r->bypass = true;
        r->fallbacks[4]++;
        /* snapshot pending jobs (release deletes while iterating) */
        DivertOwnerJob **jobs = NULL;
        size_t nj = 0, capj = 0;
        for (int i = 0; i < ROUTER_BUCKETS; i++)
            for (PendingEntry *e = r->pending_heads[i]; e; e = e->next) {
                if (nj == capj) { capj = capj ? capj * 2 : 16; jobs = xrealloc(jobs, capj * sizeof(*jobs)); }
                jobs[nj++] = e->job;
            }
        for (size_t i = 0; i < nj; i++) router_release_locked(r, jobs[i], now);
        free(jobs);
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
    if (!queue_try_push(r, job)) {
        r->fallbacks[1]++;
        router_release_locked(r, job, now);
        LeaveCriticalSection(&r->mu);
        job_free(job); /* never queued: nobody else will free it */
        return;
    }
    LeaveCriticalSection(&r->mu);
}

void divert_router_expire(DivertRouter *r, int64_t now) {
    EnterCriticalSection(&r->mu);
    DivertOwnerJob **jobs = NULL;
    size_t nj = 0, capj = 0;
    for (int i = 0; i < ROUTER_BUCKETS; i++)
        for (PendingEntry *e = r->pending_heads[i]; e; e = e->next)
            if (now >= e->job->deadline_ms) {
                if (nj == capj) { capj = capj ? capj * 2 : 16; jobs = xrealloc(jobs, capj * sizeof(*jobs)); }
                jobs[nj++] = e->job;
            }
    for (size_t i = 0; i < nj; i++) {
        r->fallbacks[2]++;
        router_release_locked(r, jobs[i], now);
    }
    free(jobs);
    if (now >= r->next_sweep_ms) {
        for (int i = 0; i < ROUTER_BUCKETS; i++) {
            DirectEntry **pp = &r->direct_heads[i];
            while (*pp) {
                if (now >= (*pp)->expires_ms) {
                    DirectEntry *dead = *pp;
                    *pp = dead->next;
                    free(dead);
                    r->direct_count--;
                } else pp = &(*pp)->next;
            }
        }
        r->next_sweep_ms = now + 60 * 1000;
    }
    LeaveCriticalSection(&r->mu);
}

void divert_router_take_fallbacks(DivertRouter *r, uint64_t out5[5]) {
    EnterCriticalSection(&r->mu);
    for (int i = 0; i < 5; i++) { out5[i] = r->fallbacks[i]; r->fallbacks[i] = 0; }
    LeaveCriticalSection(&r->mu);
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
    for (int i = 0; i < ROUTER_BUCKETS; i++)
        for (PendingEntry *e = r->pending_heads[i]; e; e = e->next) {
            if (nj == capj) { capj = capj ? capj * 2 : 16; jobs = xrealloc(jobs, capj * sizeof(*jobs)); }
            jobs[nj++] = e->job;
        }
    for (size_t i = 0; i < nj; i++) router_release_locked(r, jobs[i], now);
    free(jobs);
    r->jobs_closed = true;
    WakeAllConditionVariable(&r->jobs_cond);
    LeaveCriticalSection(&r->mu);
}

size_t divert_router_pending_count(DivertRouter *r) {
    EnterCriticalSection(&r->mu);
    size_t n = r->pending_count;
    LeaveCriticalSection(&r->mu);
    return n;
}
size_t divert_router_direct_count(DivertRouter *r) {
    EnterCriticalSection(&r->mu);
    size_t n = r->direct_count;
    LeaveCriticalSection(&r->mu);
    return n;
}
size_t divert_router_queued(DivertRouter *r) {
    EnterCriticalSection(&r->mu);
    size_t n = (size_t)r->queue_len;
    LeaveCriticalSection(&r->mu);
    return n;
}
void divert_router_set_limit(DivertRouter *r, int limit) {
    EnterCriticalSection(&r->mu);
    r->limit = limit;
    LeaveCriticalSection(&r->mu);
}
void divert_router_set_queue_capacity(DivertRouter *r, int cap) {
    EnterCriticalSection(&r->mu);
    free(r->queue);
    r->queue_cap = cap;
    r->queue = cap > 0 ? xmalloc(sizeof(DivertOwnerJob *) * (size_t)cap) : NULL;
    r->queue_head = r->queue_tail = r->queue_len = 0;
    LeaveCriticalSection(&r->mu);
}
bool divert_router_is_bypass(DivertRouter *r) {
    EnterCriticalSection(&r->mu);
    bool b = r->bypass;
    LeaveCriticalSection(&r->mu);
    return b;
}
int64_t divert_job_deadline(DivertOwnerJob *job) { return job->deadline_ms; }
