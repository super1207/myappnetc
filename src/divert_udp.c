#include "divert_udp.h"
#include "divert_internal.h"
#include "divert_socks.h"
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

#define SESSION_BUCKETS 1024
#define IDLE_MS 60000

typedef struct Datagram {
    struct Datagram *next;
    DivertAddress addr;
    DivertTuple key;
    size_t len, off;
    uint8_t *raw;
} Datagram;

typedef struct {
    Datagram *head, *tail;
    HANDLE ready;
} Queue;

typedef struct Session {
    UdpRouter *router;
    DivertTuple key;
    DWORD pid;
    Queue queue;
    struct Session *next;
    PTP_WAIT wait;
    SOCKET control, fd;
    DivertAddress address;
    int64_t last;
    bool closed;
} Session;

typedef struct Snapshot {
    void *rows;
    DWORD cap;
    struct Snapshot *next;
} Snapshot;

struct UdpRouter {
    DivertProxy *proxy;
    DivertDriver *driver;
    DivertProcessMatcher *matcher;
    volatile LONG64 *traffic;
    HANDLE cancel, thread;
    CRITICAL_SECTION lock;
    Queue input;
    Snapshot *spare_tables;
    Session *sessions[SESSION_BUCKETS];
};

static unsigned get16(const uint8_t *b) { return ((unsigned)b[0] << 8) | b[1]; }
static void put16(uint8_t *b, unsigned n) { b[0] = (uint8_t)(n >> 8); b[1] = (uint8_t)n; }

/* Only complete unicast datagrams. Unhandled packets stay on the normal bypass path. */
static size_t parse_udp(const uint8_t *b, size_t n, DivertTuple *k) {
    if (n < 28) return 0;
    size_t h;
    if (b[0] >> 4 == 4) {
        h = (b[0] & 15u) * 4;
        if (b[9] != 17 || h < 20 || get16(b+2) != n || (get16(b+6) & 0x3fff)) return 0;
        k->local.addr = ip_from_v4(b+12);
        k->remote.addr = ip_from_v4(b+16);
    } else if (b[0] >> 4 == 6 && n >= 48 && b[6] == 17 && get16(b+4)+40 == n) {
        h = 40;
        k->local.addr = ip_from_v6(b+8);
        k->remote.addr = ip_from_v6(b+24);
    } else return 0;
    if (h+8 > n || get16(b+h+4) != n-h || !ip_is_global_unicast(&k->remote.addr)) return 0;
    k->local.port = (uint16_t)get16(b+h);
    k->remote.port = (uint16_t)get16(b+h+2);
    return k->local.port && k->remote.port ? h+8 : 0;
}

static void push(Queue *q, Datagram *d) {
    if (q->tail) q->tail->next = d;
    else q->head = d;
    q->tail = d;
    SetEvent(q->ready);
}

static Datagram *take(UdpRouter *u, Queue *q) {
    EnterCriticalSection(&u->lock);
    Datagram *list = q->head;
    q->head = q->tail = NULL;
    LeaveCriticalSection(&u->lock);
    return list;
}

bool udp_submit(UdpRouter *u, uint8_t *raw, size_t len, DivertAddress *addr) {
    DivertTuple key;
    size_t off = parse_udp(raw, len, &key);
    if (!off || divert_dns_destination(&key.remote) || (addr->Flags & DIVERT_IMPOSTOR_FLAG) ||
        WaitForSingleObject(u->cancel, 0) == WAIT_OBJECT_0) return false;
    Datagram *d = xmalloc(sizeof(*d)+len);
    d->raw = (uint8_t *)(d+1);
    d->next = NULL;
    d->addr = *addr;
    d->key = key;
    d->len = len;
    d->off = off;
    memcpy(d->raw, raw, len);
    EnterCriticalSection(&u->lock);
    push(&u->input, d);
    LeaveCriticalSection(&u->lock);
    return true;
}

/* A UDP table has no remote address. Never guess between different owners. */
static bool refresh(Snapshot *t, bool v6) {
    for (;;) {
        DWORD size = t->cap;
        DWORD rc = GetExtendedUdpTable(t->rows, &size, FALSE, v6 ? AF_INET6 : AF_INET,
                                       UDP_TABLE_OWNER_PID, 0);
        if (rc == NO_ERROR) return true;
        if (rc != ERROR_INSUFFICIENT_BUFFER || size <= t->cap) break;
        t->cap = size <= MAXDWORD - 4096 ? size + 4096 : size;
        t->rows = xrealloc(t->rows, t->cap);
    }
    return false;
}

static DWORD lookup(const Snapshot *t, const AddrPort *local) {
    DWORD pid = 0;
    bool v6 = local->addr.family == 6;
    const MIB_UDPTABLE_OWNER_PID *a = t->rows;
    const MIB_UDP6TABLE_OWNER_PID *b = t->rows;
    DWORD count = v6 ? b->dwNumEntries : a->dwNumEntries;
    for (DWORD i=0; i<count; i++) {
        DWORD port = v6 ? b->table[i].dwLocalPort : a->table[i].dwLocalPort;
        if (ntohs((u_short)port) != local->port) continue;
        IpAddr ip = v6 ? ip_from_v6(b->table[i].ucLocalAddr) :
                         ip_from_v4((const uint8_t *)&a->table[i].dwLocalAddr);
        if (!ip_is_unspecified(&ip) && !ip_equal(&ip, &local->addr)) continue;
        DWORD owner = v6 ? b->table[i].dwOwningPid : a->table[i].dwOwningPid;
        if (!owner) return 0;
        if (pid && pid != owner) {
            return 0;
        }
        pid = owner;
    }
    return pid;
}

/* Each callback borrows exclusive storage. Always refresh before checking ownership. */
static DWORD inbound_owner(UdpRouter *u, const AddrPort *local) {
    EnterCriticalSection(&u->lock);
    Snapshot *t = u->spare_tables;
    if (t) u->spare_tables = t->next;
    LeaveCriticalSection(&u->lock);
    if (!t) t = xcalloc(1, sizeof(*t));
    DWORD pid = refresh(t, local->addr.family == 6) ? lookup(t, local) : 0;
    EnterCriticalSection(&u->lock);
    t->next = u->spare_tables;
    u->spare_tables = t;
    LeaveCriticalSection(&u->lock);
    return pid;
}

typedef struct {
    AddrPort local;
    DWORD pid;
} OwnerEntry;

typedef struct {
    OwnerEntry entries[64];
    uint64_t used;
} OwnerCache;

static DWORD batch_owner(OwnerCache *cache, const Snapshot *table, const AddrPort *local) {
    unsigned slot = local->port % 64;
    uint64_t bit = (uint64_t)1 << slot;
    OwnerEntry *e = &cache->entries[slot];
    if (!(cache->used & bit) || !addrport_equal(&e->local, local)) {
        e->local = *local;
        e->pid = lookup(table, local);
        cache->used |= bit;
    }
    return e->pid;
}


static SOCKET open_socket(const AddrPort *ap) {
    bool v6 = ap->addr.family == 6;
    struct sockaddr_storage sa = {0};
    struct sockaddr_in *a = (struct sockaddr_in *)&sa;
    struct sockaddr_in6 *b = (struct sockaddr_in6 *)&sa;
    sa.ss_family = (ADDRESS_FAMILY)(v6 ? AF_INET6 : AF_INET);
    if (v6) {
        b->sin6_port = htons(ap->port);
        memcpy(&b->sin6_addr, ap->addr.bytes, 16);
    } else {
        a->sin_port = htons(ap->port);
        memcpy(&a->sin_addr, ap->addr.bytes, 4);
    }
    SOCKET fd = socket(sa.ss_family, SOCK_DGRAM, IPPROTO_UDP);
    if (fd != INVALID_SOCKET && connect(fd, (struct sockaddr *)&sa,
        (int)(v6 ? sizeof(*b) : sizeof(*a))) == SOCKET_ERROR) {
        closesocket(fd);
        return INVALID_SOCKET;
    }
    return fd;
}

/* Each association has a unique UDP source port and a live TCP control socket. */
static int envelope(uint8_t *b, const AddrPort *remote) {
    int width = remote->addr.family == 4 ? 4 : 16;
    memset(b, 0, 3);
    b[3] = width == 4 ? 1 : 4;
    memcpy(b+4, remote->addr.bytes, (size_t)width);
    put16(b+4+width, remote->port);
    return 6+width;
}

/* Restore an inbound IP packet in the headroom preceding the SOCKS payload. */
static uint8_t *restore(uint8_t *payload, unsigned len, const DivertTuple *key, unsigned *size) {
    bool v6 = key->local.addr.family == 6;
    unsigned h = v6 ? 40 : 20;
    *size = h+8+len;
    if (len > (v6 ? 65527u : 65507u)) return NULL;
    uint8_t *p = payload-h-8;
    memset(p, 0, h+8);
    if (v6) {
        p[0]=0x60; p[6]=17; p[7]=64;
        put16(p+4, len+8);
        memcpy(p+8, key->remote.addr.bytes, 16);
        memcpy(p+24, key->local.addr.bytes, 16);
    } else {
        p[0]=0x45; p[8]=64; p[9]=17;
        put16(p+2, *size);
        memcpy(p+12, key->remote.addr.bytes, 4);
        memcpy(p+16, key->local.addr.bytes, 4);
    }
    put16(p+h, key->remote.port);
    put16(p+h+2, key->local.port);
    put16(p+h+4, len+8);
    return p;
}

/* One outstanding wait per association. Idle sessions hold no worker thread. */
static bool pump_session(Session *s) {
    UdpRouter *u = s->router;
    char err[512] = {0};
    if (s->control == INVALID_SOCKET) {
        AddrPort relay;
        s->control = divert_associate(u->cancel, u->proxy->socks5, &relay, err, sizeof(err));
        if (s->control == INVALID_SOCKET) {
            return false;
        }
        s->fd = open_socket(&relay);
        if (s->fd == INVALID_SOCKET || WSAEventSelect(s->fd, s->queue.ready, FD_READ) ||
            WSAEventSelect(s->control, s->queue.ready, FD_CLOSE)) {
            return false;
        }
    }
    uint8_t buf[65536+48], header[22];
    int h = envelope(header, &s->key.remote);
    Datagram *d = take(u, &s->queue);
    while (d) {
        Datagram *next = d->next;
        int bytes = (int)(d->len-d->off);
        s->address = d->addr;
        /* The stripped IP and UDP headers leave enough room for SOCKS. */
        uint8_t *frame = d->raw+d->off-h;
        memcpy(frame, header, (size_t)h);
        if (send(s->fd, (const char *)frame, h+bytes, 0) == h+bytes) {
            InterlockedAdd64(&u->traffic[0], bytes);
            s->last = now_ms();
        }
        free(d);
        d = next;
    }
    WSANETWORKEVENTS events;
    if (WSAEnumNetworkEvents(s->control, NULL, &events) || (events.lNetworkEvents & FD_CLOSE)) {
        return false;
    }
    if (WSAEnumNetworkEvents(s->fd, NULL, &events)) return false;
    if (!(events.lNetworkEvents & FD_READ)) return true;
    DWORD owner = inbound_owner(u, &s->key.local);
    if (!owner || owner != s->pid) {
        return false;
    }
    for (int i=0; i<64; i++) {
        uint8_t *frame = buf+48;
        int n = recv(s->fd, (char *)frame, 65536, 0);
        if (n == SOCKET_ERROR) {
            if (WSAGetLastError() == WSAEWOULDBLOCK) break;
            return false;
        }
        if (n < h || memcmp(header, frame, (size_t)h)) continue;
        unsigned size;
        uint8_t *ip = restore(frame+h, (unsigned)(n-h), &s->key, &size);
        DivertAddress inbound = s->address;
        if (ip && !divert_driver_inject(u->driver, ip, size, &inbound, true, err, sizeof(err))) {
            InterlockedAdd64(&u->traffic[1], n-h);
            s->last = now_ms();
        }
    }
    return true;
}

static void arm(Session *s) {
    LARGE_INTEGER due;
    due.QuadPart = -10000LL * (s->last + IDLE_MS - now_ms());
    if (due.QuadPart >= 0) due.QuadPart = -1;
    FILETIME timeout = {due.LowPart, (DWORD)due.HighPart};
    SetThreadpoolWait(s->wait, s->queue.ready, &timeout);
}

static void CALLBACK session_ready(PTP_CALLBACK_INSTANCE instance, void *ctx,
                                   PTP_WAIT wait, TP_WAIT_RESULT result) {
    (void)instance; (void)wait; (void)result;
    Session *s = ctx;
    UdpRouter *u = s->router;
    EnterCriticalSection(&u->lock);
    ResetEvent(s->queue.ready);
    bool active = !s->closed && (s->queue.head || now_ms()-s->last < IDLE_MS);
    if (!active) s->closed = true;
    LeaveCriticalSection(&u->lock);
    if (!active) return;
    bool ok = pump_session(s);
    EnterCriticalSection(&u->lock);
    if (!ok || s->closed) s->closed = true;
    else arm(s);
    LeaveCriticalSection(&u->lock);
}

/* Only the classifier edits bucket links. Disarm before joining outside the lock. */
static void reap(UdpRouter *u, bool all) {
    for (unsigned i=0; i<SESSION_BUCKETS; i++) {
        Session **link = &u->sessions[i];
        while (*link) {
            Session *s = *link;
            EnterCriticalSection(&u->lock);
            if (!all && !s->closed) {
                LeaveCriticalSection(&u->lock);
                link = &s->next;
                continue;
            }
            s->closed = true;
            *link = s->next;
            SetThreadpoolWait(s->wait, NULL, NULL);
            LeaveCriticalSection(&u->lock);
            WaitForThreadpoolWaitCallbacks(s->wait, TRUE);
            CloseThreadpoolWait(s->wait);
            if (s->fd != INVALID_SOCKET) closesocket(s->fd);
            if (s->control != INVALID_SOCKET) closesocket(s->control);
            CloseHandle(s->queue.ready);
            while (s->queue.head) {
                Datagram *d = s->queue.head;
                s->queue.head = d->next;
                free(d);
            }
            free(s);
        }
    }
}

/* Bucket chains grow independently, with no session count limit. */
static bool dispatch(UdpRouter *u, Datagram *d, DWORD pid) {
    Session **bucket = &u->sessions[divert_tuple_hash(&d->key) % SESSION_BUCKETS];
    for (Session *s = *bucket; s; s = s->next) {
        if (s->closed || pid != s->pid || !divert_tuple_equal(&d->key, &s->key)) continue;
        push(&s->queue, d);
        return true;
    }
    Session *s = calloc(1, sizeof(*s));
    if (!s) return false;
    s->router = u;
    s->key = d->key;
    s->pid = pid;
    s->control = s->fd = INVALID_SOCKET;
    s->last = now_ms();
    s->queue.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (s->queue.ready) s->wait = CreateThreadpoolWait(session_ready, s, NULL);
    if (!s->wait) {
        if (s->queue.ready) CloseHandle(s->queue.ready);
        free(s);
        return false;
    }
    s->next = *bucket;
    *bucket = s;
    push(&s->queue, d);
    arm(s);
    return true;
}

static DWORD WINAPI classify(void *arg) {
    UdpRouter *u = arg;
    int64_t next_reap = 0;
    Snapshot tables[2] = {0};
    OwnerCache owners;
    HANDLE waits[] = {u->cancel, u->input.ready};
    for (;;) {
        DWORD w = WaitForMultipleObjects(2, waits, FALSE, 1000);
        if (w == WAIT_OBJECT_0 || w == WAIT_FAILED) break;
        if (now_ms() >= next_reap) {
            reap(u, false);
            next_reap = now_ms()+1000;
        }
        Datagram *d = take(u, &u->input);
        if (!d) continue;
        owners.used = 0;
        bool tried[2] = {false}, valid[2] = {false};
        while (d) {
            Datagram *next = d->next;
            d->next = NULL;
            int v6 = d->key.local.addr.family == 6;
            if (!tried[v6]) {
                tried[v6] = true;
                valid[v6] = refresh(&tables[v6], v6 != 0);
            }
            DWORD pid = valid[v6] ? batch_owner(&owners, &tables[v6], &d->key.local) : 0;
            char err[512] = {0}, *route = NULL, *app = NULL;
            if (pid) {
                (void)divert_match_pid(u->matcher, &d->key, pid, &route, &app, err, sizeof(err));
            }
            bool accepted = false;
            if (route && *route) {
                EnterCriticalSection(&u->lock);
                accepted = dispatch(u, d, pid);
                LeaveCriticalSection(&u->lock);
            } else {
                (void)divert_driver_inject(u->driver, d->raw, d->len, &d->addr, false, err, sizeof(err));
            }
            free(app);
            free(route);
            if (!accepted) free(d);
            d = next;
        }
    }
    free(tables[0].rows);
    free(tables[1].rows);
    reap(u, true);
    return 0;
}

UdpRouter *udp_start(DivertProxy *proxy, DivertDriver *driver, DivertProcessMatcher *matcher,
                     HANDLE cancel, volatile LONG64 *traffic) {
    UdpRouter *u = xcalloc(1, sizeof(*u));
    u->proxy = proxy;
    u->driver = driver;
    u->matcher = matcher;
    u->cancel = cancel;
    u->traffic = traffic;
    InitializeCriticalSection(&u->lock);
    u->input.ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (u->input.ready) u->thread = CreateThread(NULL, 0, classify, u, 0, NULL);
    if (!u->thread) { udp_free(u); return NULL; }
    return u;
}

void udp_free(UdpRouter *u) {
    if (!u) return;
    if (u->thread) {
        WaitForSingleObject(u->thread, INFINITE);
        CloseHandle(u->thread);
    }
    Datagram *d = take(u, &u->input);
    while (d) {
        Datagram *next = d->next;
        char err[256];
        divert_driver_inject(u->driver, d->raw, d->len, &d->addr, false, err, sizeof(err));
        free(d);
        d = next;
    }
    while (u->spare_tables) {
        Snapshot *t = u->spare_tables;
        u->spare_tables = t->next;
        free(t->rows);
        free(t);
    }
    if (u->input.ready) CloseHandle(u->input.ready);
    DeleteCriticalSection(&u->lock);
    free(u);
}
