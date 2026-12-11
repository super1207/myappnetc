#include "divert_flows.h"
#include <string.h>

#define FLOW_BUCKETS 8192

struct DivertFlow {
    char *route;
    DivertTuple original;
    uint16_t translated;
    uint32_t seq;
    int64_t expires_ms; /* 0 = none (claimed) */
    bool claimed;
    SOCKET conn;
    bool has_conn;
    DivertFlow *next_forward;
    DivertFlow *next_reverse;
};

struct DivertFlowTable {
    CRITICAL_SECTION mu;
    DivertFlow **forward_heads;
    DivertFlow **reverse_heads;
    DivertFlow **all;
    size_t count;
    size_t all_cap;
    uint8_t *used; /* 65536 bool */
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
    t->used = xmalloc(65536);
    memset(t->used, 0, 65536);
    t->next_port = 49152;
    t->relay = relay_port;
    t->limit = limit;
    return t;
}

static void flow_free(DivertFlow *f) {
    free(f->route);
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
    for (size_t i = 0; i < t->count; i++) {
        if (t->all[i] == f) {
            t->all[i] = t->all[t->count - 1];
            t->count--;
            break;
        }
    }
    t->used[f->translated] = 0;
}

static void expire_locked(DivertFlowTable *t, int64_t now) {
    for (size_t i = 0; i < t->count;) {
        DivertFlow *f = t->all[i];
        if (f->expires_ms != 0 && now >= f->expires_ms) {
            unlink_flow(t, f);
            flow_free(f);
        } else i++;
    }
}

void divert_flow_expire(DivertFlowTable *t, int64_t now_ms_value) {
    EnterCriticalSection(&t->mu);
    expire_locked(t, now_ms_value);
    LeaveCriticalSection(&t->mu);
}

int divert_flow_add_route(DivertFlowTable *t, const DivertPacket *p, const char *route,
                          char *err, size_t errlen) {
    EnterCriticalSection(&t->mu);
    if (t->stopping) {
        set_err(err, errlen, "interception is stopping");
        LeaveCriticalSection(&t->mu);
        return -1;
    }
    expire_locked(t, now_ms());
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
    if ((int)t->count >= t->limit) {
        set_err(err, errlen, "connection limit reached (includes TCP close retention)");
        LeaveCriticalSection(&t->mu);
        return -1;
    }
    for (int i = 0; i < 16384; i++) {
        uint16_t port = t->next_port;
        t->next_port++;
        if (t->next_port == 0) t->next_port = 49152;
        if (port == t->relay || t->used[port]) continue;
        DivertFlow *f = xmalloc(sizeof(*f));
        memset(f, 0, sizeof(*f));
        f->route = xstrdup(route ? route : "default");
        f->original = p->key;
        f->translated = port;
        f->seq = p->seq;
        f->expires_ms = now_ms() + DIVERT_RETAIN_CLOSED_MS;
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
        t->all[t->count++] = f;
        t->used[port] = 1;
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
    f->expires_ms = 0;
    LeaveCriticalSection(&t->mu);
    return f;
}

void divert_flow_release(DivertFlowTable *t, DivertFlow *f) {
    EnterCriticalSection(&t->mu);
    f->has_conn = false;
    f->conn = INVALID_SOCKET;
    f->expires_ms = now_ms() + DIVERT_RETAIN_CLOSED_MS;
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

size_t divert_flow_count(DivertFlowTable *t) {
    EnterCriticalSection(&t->mu);
    size_t n = t->count;
    LeaveCriticalSection(&t->mu);
    return n;
}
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
    free(t->used);
    DeleteCriticalSection(&t->mu);
    free(t);
}
