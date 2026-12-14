#include "divert_flows.h"
#include <string.h>

#define FLOW_BUCKETS 8192

struct DivertFlow {
    char *route;
    char *app;
    DivertTuple original;
    uint16_t translated;
    uint32_t seq;
    int64_t expires_ms; /* 0 = none (claimed) */
    bool claimed;
    SOCKET conn;
    bool has_conn;
    size_t index;
    DivertFlow *older, *newer;
    DivertFlow *next_forward;
    DivertFlow *next_reverse;
};

struct DivertFlowTable {
    CRITICAL_SECTION mu;
    DivertFlow **forward_heads;
    DivertFlow **reverse_heads;
    DivertFlow **all;
    size_t count, active;
    DivertFlow *oldest, *newest;
    size_t all_cap;
    uint64_t reclaimed;
    uint16_t next_port;
    uint16_t relay;
    int limit;
    bool stopping;
};

DivertFlowTable *divert_flow_table_new(uint16_t relay_port, int limit) {
    DivertFlowTable *t = xmalloc(sizeof(*t));
    memset(t, 0, sizeof(*t));
    InitializeCriticalSection(&t->mu);
    t->forward_heads = xmalloc(FLOW_BUCKETS * sizeof(DivertFlow *));
    t->reverse_heads = xmalloc(FLOW_BUCKETS * sizeof(DivertFlow *));
    memset(t->forward_heads, 0, FLOW_BUCKETS * sizeof(DivertFlow *));
    memset(t->reverse_heads, 0, FLOW_BUCKETS * sizeof(DivertFlow *));
    t->next_port = 49152;
    t->relay = relay_port;
    t->limit = limit;
    return t;
}

static void flow_free(DivertFlow *f) {
    free(f->route);
    free(f->app);
    free(f);
}

static DivertTuple reverse_key_of(DivertFlowTable *t, const DivertFlow *f) {
    DivertTuple k;
    k.local = addrport_make(f->original.local.addr, t->relay);
    k.remote = addrport_make(f->original.remote.addr, f->translated);
    return k;
}

static size_t bucket_of(const DivertTuple *key) {
    return divert_tuple_hash(key) & (FLOW_BUCKETS - 1);
}

static DivertFlow *lookup_forward(DivertFlowTable *t, const DivertTuple *key) {
    size_t b = bucket_of(key);
    for (DivertFlow *f = t->forward_heads[b]; f; f = f->next_forward)
        if (divert_tuple_equal(&f->original, key)) return f;
    return NULL;
}
static DivertFlow *lookup_reverse(DivertFlowTable *t, const DivertTuple *key) {
    size_t b = bucket_of(key);
    for (DivertFlow *f = t->reverse_heads[b]; f; f = f->next_reverse) {
        DivertTuple rk = reverse_key_of(t, f);
        if (divert_tuple_equal(&rk, key)) return f;
    }
    return NULL;
}

/* Pending and closed mappings have the same retention interval, so their
 * expiration order is FIFO. Live sockets are never on this list. */
static void retain(DivertFlowTable *t, DivertFlow *f) {
    f->expires_ms = now_ms() + DIVERT_RETAIN_CLOSED_MS;
    f->older = t->newest;
    f->newer = NULL;
    if (t->newest) t->newest->newer = f;
    else t->oldest = f;
    t->newest = f;
}
static void unretain(DivertFlowTable *t, DivertFlow *f) {
    if (f->older) f->older->newer = f->newer;
    else t->oldest = f->newer;
    if (f->newer) f->newer->older = f->older;
    else t->newest = f->older;
    f->older = f->newer = NULL;
    f->expires_ms = 0;
}
static void unlink_flow(DivertFlowTable *t, DivertFlow *f) {
    size_t bf = bucket_of(&f->original);
    DivertFlow **pp = &t->forward_heads[bf];
    while (*pp && *pp != f) pp = &(*pp)->next_forward;
    if (*pp) *pp = f->next_forward;
    DivertTuple rk = reverse_key_of(t, f);
    size_t br = bucket_of(&rk);
    pp = &t->reverse_heads[br];
    while (*pp && *pp != f) pp = &(*pp)->next_reverse;
    if (*pp) *pp = f->next_reverse;
    unretain(t, f);
    if (!f->claimed) t->active--;
    t->all[f->index] = t->all[--t->count];
    t->all[f->index]->index = f->index;
}

static void expire_locked(DivertFlowTable *t, int64_t now) {
    while (t->oldest && now >= t->oldest->expires_ms) {
        DivertFlow *f = t->oldest;
        unlink_flow(t, f);
        flow_free(f);
    }
}

void divert_flow_expire(DivertFlowTable *t, int64_t now_ms_value) {
    EnterCriticalSection(&t->mu);
    expire_locked(t, now_ms_value);
    LeaveCriticalSection(&t->mu);
}

int divert_flow_add_route(DivertFlowTable *t, const DivertPacket *p, const char *route, const char *app,
                          char *err, size_t errlen) {
    EnterCriticalSection(&t->mu);
    if (t->stopping) {
        set_err(err, errlen, "interception is stopping");
        LeaveCriticalSection(&t->mu);
        return -1;
    }
    expire_locked(t, now_ms());
    /* Bound retained memory even with many different destination IPs. */
    if (t->count >= 65536) {
        DivertFlow *old = t->oldest;
        while (old && !old->claimed) old = old->newer;
        if (old) {
            unlink_flow(t, old);
            flow_free(old);
            t->reclaimed++;
        }
    }
    DivertFlow *existing = lookup_forward(t, &p->key);
    if (existing) {
        if (existing->seq == p->seq) {
            LeaveCriticalSection(&t->mu);
            return 0;
        }
        set_err(err, errlen, "previous tuple still draining; reconnect with a fresh source port");
        LeaveCriticalSection(&t->mu);
        return -1;
    }
    if ((int)t->active >= t->limit) {
        set_err(err, errlen, "active connection limit reached");
        LeaveCriticalSection(&t->mu);
        return -1;
    }
    /* Ports only need to be unique within a reverse address pair. Keep
     * retained mappings for late packets until that pair runs out of space. */
    DivertTuple reverse = {addrport_make(p->key.local.addr, t->relay), p->key.remote};
    DivertFlow *oldest_closed = NULL;
    uint16_t port = 0;
    for (int i = 0; i < 64512; i++) {
        uint16_t candidate = t->next_port++;
        if (!t->next_port) t->next_port = 1024;
        if (candidate == t->relay) continue;
        reverse.remote.port = candidate;
        DivertFlow *busy = lookup_reverse(t, &reverse);
        if (!busy) { port = candidate; break; }
        if (busy->claimed && !busy->has_conn &&
            (!oldest_closed || busy->expires_ms < oldest_closed->expires_ms))
            oldest_closed = busy;
    }
    if (!port && oldest_closed) {
        port = oldest_closed->translated;
        unlink_flow(t, oldest_closed);
        flow_free(oldest_closed);
        t->reclaimed++;
    }
    if (port) {
        DivertFlow *f = xmalloc(sizeof(*f));
        memset(f, 0, sizeof(*f));
        f->route = xstrdup(route ? route : "default");
        f->app = xstrdup(app && *app ? app : "未知程序");
        f->original = p->key;
        f->translated = port;
        f->seq = p->seq;
        retain(t, f);
        f->conn = INVALID_SOCKET;
        size_t bf = bucket_of(&f->original);
        f->next_forward = t->forward_heads[bf];
        t->forward_heads[bf] = f;
        DivertTuple rk = reverse_key_of(t, f);
        size_t br = bucket_of(&rk);
        f->next_reverse = t->reverse_heads[br];
        t->reverse_heads[br] = f;
        if (t->count == t->all_cap) {
            t->all_cap = t->all_cap ? t->all_cap * 2 : 64;
            t->all = xrealloc(t->all, t->all_cap * sizeof(DivertFlow *));
        }
        f->index = t->count;
        t->all[t->count++] = f;
        t->active++;
        LeaveCriticalSection(&t->mu);
        return 0;
    }
    set_err(err, errlen, "translated port pool exhausted");
    LeaveCriticalSection(&t->mu);
    return -1;
}

void divert_flow_rewrite(DivertFlowTable *t, DivertPacket *p, bool *mapped, bool *drop) {
    *mapped = false;
    *drop = false;
    EnterCriticalSection(&t->mu);
    DivertFlow *f = lookup_reverse(t, &p->key);
    if (f) {
        divert_packet_reflect(p, &f->original.remote, &f->original.local);
        *mapped = true;
        LeaveCriticalSection(&t->mu);
        return;
    }
    f = lookup_forward(t, &p->key);
    if (f) {
        if (p->syn && !p->ack && p->seq != f->seq) {
            *mapped = true;
            *drop = true;
            LeaveCriticalSection(&t->mu);
            return;
        }
        AddrPort src = addrport_make(f->original.remote.addr, f->translated);
        AddrPort dst = addrport_make(f->original.local.addr, t->relay);
        divert_packet_reflect(p, &src, &dst);
        *mapped = true;
        LeaveCriticalSection(&t->mu);
        return;
    }
    LeaveCriticalSection(&t->mu);
}

DivertFlow *divert_flow_claim(DivertFlowTable *t, SOCKET conn, const AddrPort *local, const AddrPort *remote) {
    DivertTuple key;
    key.local = addrport_make(ip_unmap(&local->addr), local->port);
    key.remote = addrport_make(ip_unmap(&remote->addr), remote->port);
    EnterCriticalSection(&t->mu);
    DivertFlow *f = lookup_reverse(t, &key);
    if (t->stopping || !f || f->claimed) {
        LeaveCriticalSection(&t->mu);
        return NULL;
    }
    f->claimed = true;
    f->conn = conn;
    f->has_conn = true;
    unretain(t, f);
    LeaveCriticalSection(&t->mu);
    return f;
}

void divert_flow_release(DivertFlowTable *t, DivertFlow *f) {
    EnterCriticalSection(&t->mu);
    f->has_conn = false;
    f->conn = INVALID_SOCKET;
    t->active--;
    retain(t, f);
    LeaveCriticalSection(&t->mu);
}

void divert_flow_stop(DivertFlowTable *t) {
    /* Mark the table stopping so no new connection can be claimed. Sockets are
     * NOT touched here: a relay handler owns its connection and resets it
     * itself when the run loop signals cancellation (closing a socket that
     * another thread is blocked on is undefined for raw Winsock handles). */
    EnterCriticalSection(&t->mu);
    t->stopping = true;
    LeaveCriticalSection(&t->mu);
}

uint64_t divert_flow_take_reclaimed(DivertFlowTable *t) {
    EnterCriticalSection(&t->mu);
    uint64_t count = t->reclaimed;
    t->reclaimed = 0;
    LeaveCriticalSection(&t->mu);
    return count;
}
size_t divert_flow_count(DivertFlowTable *t) {
    EnterCriticalSection(&t->mu);
    size_t n = t->active;
    LeaveCriticalSection(&t->mu);
    return n;
}
const char *divert_flow_app(DivertFlow *f) { return f->app; }
const char *divert_flow_route(DivertFlow *f) { return f->route; }
DivertTuple divert_flow_original(DivertFlow *f) { return f->original; }

void divert_flow_table_free(DivertFlowTable *t) {
    if (!t) return;
    for (size_t i = 0; i < t->count; i++) {
        if (t->all[i]->has_conn && t->all[i]->conn != INVALID_SOCKET)
            closesocket(t->all[i]->conn);
        flow_free(t->all[i]);
    }
    free(t->all);
    free(t->forward_heads);
    free(t->reverse_heads);
    DeleteCriticalSection(&t->mu);
    free(t);
}
