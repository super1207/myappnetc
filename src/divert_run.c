#include "divert_internal.h"
#include "divert_driver.h"
#include "divert_udp.h"
#include "divert_packet.h"
#include "divert_flows.h"
#include "divert_routing.h"
#include "divert_owner.h"
#include "divert_socks.h"
#include "sockutil.h"
#include <string.h>
#include <stdio.h>

const char *divert_proxy_select_route(void *ctx, const char *path, const AddrPort *remote);

#define SETUP_WORKERS 16
#define RELAY_WORKERS 4

typedef struct Relay Relay;
typedef struct {
    HANDLE incoming;
    HANDLE thread;
    Relay **items;
    WSAPOLLFD *fds;
    size_t count, capacity;
} RelayWorker;

typedef struct {
    DivertProxy *proxy;
    DivertDriver *driver;
    UdpRouter *udp;
    DivertFlowTable *table;
    DivertRouter *router;
    DivertProcessMatcher *matcher;
    HANDLE relay_cancel;     /* set when run loop ends */
    HANDLE fail_event;
    CRITICAL_SECTION fail_mu;
    char fail_err[1024];
    bool has_fail;
    HANDLE setup;
    HANDLE setup_threads[SETUP_WORKERS];
    RelayWorker relays[RELAY_WORKERS];
    volatile LONG next_relay;
} RunCtx;

typedef struct {
    char *data;
    int offset, size;
    bool done;
} Pipe;

struct Relay {
    RunCtx *run;
    SOCKET conn;
    DivertFlow *flow;
    DivertStream stream;
    Pipe pipes[2];
};

static void run_fail(RunCtx *rc, const char *err) {
    EnterCriticalSection(&rc->fail_mu);
    if (!rc->has_fail) {
        snprintf(rc->fail_err, sizeof(rc->fail_err), "%s", err);
        rc->has_fail = true;
        SetEvent(rc->fail_event);
    }
    LeaveCriticalSection(&rc->fail_mu);
}

static int owner_fn(void *ctx, const DivertTuple *key, char **route_out, char **app_out,
                    char *err, size_t errlen) {
    RunCtx *rc = (RunCtx *)ctx;
    return divert_matcher_matches(rc->matcher, key, route_out, app_out, err, errlen);
}

static void relay_close(Relay *r, const char *error) {
    if (error) {
        if (*error && WaitForSingleObject(r->run->relay_cancel, 0) != WAIT_OBJECT_0) {
            DivertTuple key = divert_flow_original(r->flow);
            divert_log_closed(r->run->proxy, &key.remote, r->stream.app, error);
        }
        reset_tcp(r->conn);
        reset_tcp(r->stream.upstream);
    } else {
        closesocket(r->conn);
        closesocket(r->stream.upstream);
    }
    for (int i = 0; i < 2; i++) free(r->pipes[i].data);
    divert_flow_release(r->run->table, r->flow);
    free(r);
}

/* Completion ports carry ownership, not socket I/O. A null key ends a
 * queue after all producers have stopped and all prior work was consumed. */
static bool enqueue(HANDLE queue, Relay *r) {
    return PostQueuedCompletionStatus(queue, 0, (ULONG_PTR)r, NULL) != FALSE;
}
static bool dequeue(HANDLE queue, DWORD wait, Relay **out) {
    DWORD n;
    ULONG_PTR key;
    OVERLAPPED *ov;
    if (!GetQueuedCompletionStatus(queue, &n, &key, &ov, wait)) return false;
    *out = (Relay *)key;
    return true;
}

static DWORD WINAPI setup_thread(LPVOID arg) {
    RunCtx *rc = arg;
    Relay *r;
    while (dequeue(rc->setup, INFINITE, &r) && r) {
        if (WaitForSingleObject(rc->relay_cancel, 0) == WAIT_OBJECT_0) {
            relay_close(r, "");
            continue;
        }
        DivertTuple orig = divert_flow_original(r->flow);
        char err[1024] = {0};
        if (divert_handle_route(rc->proxy, rc->relay_cancel, r->conn, &orig.remote,
                                divert_flow_route(r->flow), &r->stream, err, sizeof(err))) {
            relay_close(r, err);
            continue;
        }
        u_long mode = 1;
        if (ioctlsocket(r->conn, FIONBIO, &mode) || ioctlsocket(r->stream.upstream, FIONBIO, &mode)) {
            sock_format_error(err, sizeof(err), WSAGetLastError());
            relay_close(r, err);
            continue;
        }
        unsigned idx = (unsigned)InterlockedIncrement(&rc->next_relay) % RELAY_WORKERS;
        if (!enqueue(rc->relays[idx].incoming, r)) relay_close(r, "中继队列不可用");
    }
    return 0;
}

/* One outstanding buffer per direction supplies backpressure. Release it
 * when drained, so idle sockets do not retain their peak memory usage. */
static volatile LONG64 traffic_bytes[2];

void divert_traffic_totals(uint64_t bytes[2]) {
    for (int i = 0; i < 2; ++i)
        bytes[i] = (uint64_t)InterlockedCompareExchange64(&traffic_bytes[i], 0, 0);
}

static int pump(Pipe *p, WSAPOLLFD *src, WSAPOLLFD *dst, volatile LONG64 *counter) {
    if (p->done) return 0;
    if (p->size) {
        if (!(dst->revents & (POLLWRNORM | POLLHUP))) return 0;
        int n = send(dst->fd, p->data + p->offset, p->size, 0);
        if (n == SOCKET_ERROR) return WSAGetLastError();
        if (!n) return WSAECONNRESET;
        if (counter) InterlockedAdd64(counter, n);
        p->offset += n;
        p->size -= n;
        if (!p->size) {
            free(p->data);
            p->data = NULL;
            p->offset = 0;
        }
    } else if (src->revents & (POLLRDNORM | POLLHUP)) {
        char buf[16384];
        int n = recv(src->fd, buf, sizeof(buf), 0);
        if (n == SOCKET_ERROR) return WSAGetLastError();
        if (!n) {
            if (shutdown(dst->fd, SD_SEND)) return WSAGetLastError();
            p->done = true;
        } else {
            p->data = xmalloc((size_t)n);
            memcpy(p->data, buf, (size_t)n);
            p->size = n;
        }
    }
    return 0;
}

static DWORD WINAPI relay_thread(LPVOID arg) {
    RelayWorker *w = arg;
    for (;;) {
        Relay *r;
        while (dequeue(w->incoming, w->count ? 0 : INFINITE, &r)) {
            if (!r) {
                while (w->count) relay_close(w->items[--w->count], "");
                return 0;
            }
            if (w->count == w->capacity) {
                w->capacity = w->capacity ? w->capacity * 2 : 64;
                w->items = xrealloc(w->items, w->capacity * sizeof(*w->items));
                w->fds = xrealloc(w->fds, 2 * w->capacity * sizeof(*w->fds));
            }
            w->items[w->count++] = r;
        }
        if (!w->count) continue;
        for (size_t i = 0; i < w->count; i++) {
            r = w->items[i];
            WSAPOLLFD *pair = w->fds + 2 * i;
            memset(pair, 0, 2 * sizeof(*pair));
            pair[0].fd = r->conn;
            pair[1].fd = r->stream.upstream;
            for (int j = 0; j < 2; j++) {
                Pipe *p = &r->pipes[j];
                if (p->done) continue;
                if (p->size) pair[1-j].events |= POLLWRNORM;
                else pair[j].events |= POLLRDNORM;
            }
        }
        int ready = WSAPoll(w->fds, (ULONG)(2 * w->count), 15);
        if (!ready) continue;
        int poll_error = ready == SOCKET_ERROR ? WSAGetLastError() : 0;
        for (size_t i = w->count; i-- > 0;) {
            WSAPOLLFD *pair = w->fds + 2 * i;
            int events = pair[0].revents | pair[1].revents;
            if (!events && !poll_error) continue;
            r = w->items[i];
            int code = poll_error;
            if (events & (POLLERR | POLLNVAL)) code = WSAECONNRESET;
            for (int j = 0; !code && j < 2; j++) {
                code = pump(&r->pipes[j], &pair[j], &pair[1-j], &traffic_bytes[j]);
                if (code == WSAEWOULDBLOCK) code = 0;
            }
            if (!code && !(r->pipes[0].done && r->pipes[1].done)) continue;
            char err[512];
            if (code) sock_format_error(err, sizeof(err), code);
            relay_close(r, code ? err : NULL);
            w->items[i] = w->items[--w->count];
        }
    }
}

static bool start_workers(RunCtx *rc) {
    rc->setup = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, SETUP_WORKERS);
    if (!rc->setup) return false;
    for (int i = 0; i < RELAY_WORKERS; i++) {
        RelayWorker *w = &rc->relays[i];
        w->incoming = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        if (!w->incoming) return false;
        w->thread = CreateThread(NULL, 0, relay_thread, w, 0, NULL);
        if (!w->thread) return false;
    }
    for (int i = 0; i < SETUP_WORKERS; i++) {
        rc->setup_threads[i] = CreateThread(NULL, 0, setup_thread, rc, 0, NULL);
        if (!rc->setup_threads[i]) return false;
    }
    return true;
}
static void stop_workers(RunCtx *rc) {
    for (int i = 0; i < SETUP_WORKERS; i++)
        if (rc->setup_threads[i]) enqueue(rc->setup, NULL);
    for (int i = 0; i < SETUP_WORKERS; i++) {
        if (!rc->setup_threads[i]) continue;
        WaitForSingleObject(rc->setup_threads[i], INFINITE);
        CloseHandle(rc->setup_threads[i]);
    }
    if (rc->setup) CloseHandle(rc->setup);
    for (int i = 0; i < RELAY_WORKERS; i++) {
        RelayWorker *w = &rc->relays[i];
        if (w->thread) {
            enqueue(w->incoming, NULL);
            WaitForSingleObject(w->thread, INFINITE);
            CloseHandle(w->thread);
        }
        if (w->incoming) CloseHandle(w->incoming);
        free(w->items);
        free(w->fds);
    }
}

typedef struct {
    RunCtx *run;
    SOCKET listener;
} AcceptJob;

static DWORD WINAPI accept_thread(LPVOID arg) {
    AcceptJob *job = (AcceptJob *)arg;
    RunCtx *rc = job->run;
    for (;;) {
        struct sockaddr_storage sa;
        int salen = sizeof(sa);
        SOCKET conn = accept(job->listener, (struct sockaddr *)&sa, &salen);
        if (conn == INVALID_SOCKET) {
            if (WaitForSingleObject(rc->relay_cancel, 0) != WAIT_OBJECT_0) {
                char e[512];
                sock_format_error(e, sizeof(e), WSAGetLastError());
                run_fail(rc, e);
            }
            return 0;
        }
        /* local/remote AddrPort from accepted socket */
        AddrPort local, remote;
        {
            struct sockaddr_storage la, ra;
            int ll = sizeof(la), rl = sizeof(ra);
            if (getpeername(conn, (struct sockaddr *)&ra, &rl) != 0 ||
                getsockname(conn, (struct sockaddr *)&la, &ll) != 0) {
                divert_reset_tcp(conn);
                continue;
            }
            memset(&local, 0, sizeof(local));
            memset(&remote, 0, sizeof(remote));
            if (la.ss_family == AF_INET) {
                struct sockaddr_in *in = (struct sockaddr_in *)&la;
                local.addr = ip_from_v4((uint8_t *)&in->sin_addr);
                local.port = ntohs(in->sin_port);
            } else {
                struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&la;
                local.addr = ip_from_v6((uint8_t *)&in6->sin6_addr);
                local.port = ntohs(in6->sin6_port);
            }
            if (ra.ss_family == AF_INET) {
                struct sockaddr_in *in = (struct sockaddr_in *)&ra;
                remote.addr = ip_from_v4((uint8_t *)&in->sin_addr);
                remote.port = ntohs(in->sin_port);
            } else {
                struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&ra;
                remote.addr = ip_from_v6((uint8_t *)&in6->sin6_addr);
                remote.port = ntohs(in6->sin6_port);
            }
        }
        DivertFlow *f = divert_flow_claim(rc->table, conn, &local, &remote);
        if (!f) {
            divert_reset_tcp(conn);
            continue;
        }
        Relay *r = xcalloc(1, sizeof(*r));
        r->run = rc;
        r->conn = conn;
        r->flow = f;
        r->stream.app = divert_flow_app(f);
        r->stream.upstream = INVALID_SOCKET;
        if (!enqueue(rc->setup, r)) relay_close(r, "连接队列不可用");
    }
}

typedef struct { RunCtx *run; } RecvJob;

static DWORD WINAPI recv_thread(LPVOID arg) {
    RecvJob *job = (RecvJob *)arg;
    RunCtx *rc = job->run;
    uint8_t buf[65575];
    for (;;) {
        uint32_t n = 0;
        DivertAddress addr;
        memset(&addr, 0, sizeof(addr));
        char err[512];
        if (divert_driver_recv(rc->driver, buf, sizeof(buf), &n, &addr, err, sizeof(err)) != 0) {
            if (WaitForSingleObject(rc->relay_cancel, 0) != WAIT_OBJECT_0) {
                char wrapped[1200];
                snprintf(wrapped, sizeof(wrapped), "receive packet: %s", err);
                run_fail(rc, wrapped);
            }
            return 0;
        }
        if (rc->udp && udp_submit(rc->udp, buf, n, &addr)) continue;
        divert_router_process(rc->router, buf, n, &addr);
    }
}

static DWORD WINAPI worker_thread(LPVOID arg) {
    RunCtx *rc = (RunCtx *)arg;
    for (;;) {
        DivertOwnerJob *job = divert_router_next_job(rc->router);
        if (!job) return 0;
        divert_router_resolve(rc->router, job, rc->proxy->logger, rc->proxy->logger_ctx);
    }
}

static DWORD WINAPI janitor_thread(LPVOID arg) {
    RunCtx *rc = (RunCtx *)arg;
    int64_t next_maintenance = now_ms();
    for (;;) {
        DWORD w = WaitForSingleObject(rc->relay_cancel, 10);
        if (w == WAIT_OBJECT_0) {
            divert_router_stop(rc->router);
            return 0;
        }
        int64_t now = now_ms();
        divert_router_expire(rc->router, now, rc->proxy->logger, rc->proxy->logger_ctx);
        if (now < next_maintenance) continue;
        next_maintenance = now + 1000;
        divert_flow_expire(rc->table, now);
    }
}

static void inject_adapter(void *ctx, uint8_t *raw, size_t len, DivertAddress *addr, bool modified) {
    RunCtx *rc = (RunCtx *)ctx;
    char err[1024];
    if (divert_driver_inject(rc->driver, raw, len, addr, modified, err, sizeof(err)) != 0) {
        char wrapped[1400];
        snprintf(wrapped, sizeof(wrapped), "inject packet: %s", err);
        run_fail(rc, wrapped);
    }
}

static SOCKET make_listener(int family, uint16_t port, char *err, size_t errlen) {
    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        sock_format_error(err, errlen, WSAGetLastError());
        return INVALID_SOCKET;
    }
    if (family == AF_INET6) {
        BOOL only = TRUE;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&only, sizeof(only));
    }
    struct sockaddr_storage sa;
    int salen;
    memset(&sa, 0, sizeof(sa));
    if (family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)&sa;
        in->sin_family = AF_INET;
        in->sin_addr.s_addr = htonl(0);
        in->sin_port = htons(port);
        salen = sizeof(*in);
    } else {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&sa;
        in6->sin6_family = AF_INET6;
        in6->sin6_addr = in6addr_any;
        in6->sin6_port = htons(port);
        salen = sizeof(*in6);
    }
    if (bind(s, (struct sockaddr *)&sa, salen) == SOCKET_ERROR) {
        sock_format_error(err, errlen, WSAGetLastError());
        closesocket(s);
        return INVALID_SOCKET;
    }
    if (listen(s, SOMAXCONN) == SOCKET_ERROR) {
        sock_format_error(err, errlen, WSAGetLastError());
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

int divert_run_internal(DivertProxy *p, char *err, size_t errlen) {
    sock_init_once();
    RunCtx rc;
    memset(&rc, 0, sizeof(rc));
    rc.proxy = p;
    rc.fail_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (rc.fail_event) rc.relay_cancel = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!rc.relay_cancel) {
        set_err_win32(err, errlen, "create engine event: ", GetLastError());
        if (rc.fail_event) CloseHandle(rc.fail_event);
        return -1;
    }
    InitializeCriticalSection(&rc.fail_mu);
    SOCKET listeners[2];
    listeners[0] = INVALID_SOCKET;
    listeners[1] = INVALID_SOCKET;
    char lerr[1024];
    /* tcp4 listener */
    listeners[0] = make_listener(AF_INET, p->relay_port, lerr, sizeof(lerr));
    if (listeners[0] == INVALID_SOCKET) {
        set_err(err, errlen, "listen 0.0.0.0:%u: %s", p->relay_port, lerr);
        goto cleanup_no_run;
    }
    listeners[1] = make_listener(AF_INET6, p->relay_port, lerr, sizeof(lerr));
    if (listeners[1] == INVALID_SOCKET) {
        set_err(err, errlen, "listen [::]:%u: %s", p->relay_port, lerr);
        closesocket(listeners[0]);
        goto cleanup_no_run;
    }
    {
        char *filter = divert_packet_filter(&p->target_set, p->relay_port);
        if (p->default_handler_ctx) {
            char *both = xasprintf("(%s) or (outbound and udp and !loopback and !impostor)", filter);
            free(filter);
            filter = both;
        }
        rc.driver = divert_driver_open(p->dll_dir, filter, p->windivert_priority, lerr, sizeof(lerr));
        free(filter);
        if (!rc.driver) {
            set_err(err, errlen, "%s", lerr);
            closesocket(listeners[0]);
            closesocket(listeners[1]);
            goto cleanup_no_run;
        }
    }
    rc.table = divert_flow_table_new(p->relay_port);
    rc.matcher = divert_matcher_new(divert_proxy_select_route, p);
    rc.router = divert_router_new(&p->target_set, rc.table, owner_fn, &rc, inject_adapter, &rc);
    HANDLE accepts[2] = {NULL, NULL};
    HANDLE workers[4] = {NULL};
    HANDLE recv_th = NULL, janitor_th = NULL;
    AcceptJob ajobs[2];
    if (p->default_handler_ctx) {
        rc.udp = udp_start(p, rc.driver, rc.matcher, rc.relay_cancel, traffic_bytes);
        if (!rc.udp) goto spawn_failed;
    }
    if (!start_workers(&rc)) goto spawn_failed;
    for (int i = 0; i < 2; i++) {
        ajobs[i].run = &rc;
        ajobs[i].listener = listeners[i];
        accepts[i] = CreateThread(NULL, 0, accept_thread, &ajobs[i], 0, NULL);
        if (!accepts[i]) goto spawn_failed;
    }
    for (int i = 0; i < 4; i++) {
        workers[i] = CreateThread(NULL, 0, worker_thread, &rc, 0, NULL);
        if (!workers[i]) goto spawn_failed;
    }
    RecvJob rjob;
    rjob.run = &rc;
    recv_th = CreateThread(NULL, 0, recv_thread, &rjob, 0, NULL);
    if (!recv_th) goto spawn_failed;
    janitor_th = CreateThread(NULL, 0, janitor_thread, &rc, 0, NULL);
    if (!janitor_th) goto spawn_failed;
    SetEvent(p->ready_event);
    /* wait for cancel or fatal failure */
    {
        HANDLE waits[2] = {p->cancel_event, rc.fail_event};
        WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    }
    goto stop;
spawn_failed:
    set_err_win32(lerr, sizeof(lerr), "create engine thread: ", GetLastError());
    run_fail(&rc, lerr);
stop:
    SetEvent(rc.relay_cancel);
    divert_router_stop(rc.router);
    divert_flow_stop(rc.table);
    closesocket(listeners[0]);
    closesocket(listeners[1]);
    for (int i = 0; i < 2; i++)
        if (accepts[i]) { WaitForSingleObject(accepts[i], INFINITE); CloseHandle(accepts[i]); }
    stop_workers(&rc);
    /* Keep interception/NAT maps alive 200 ms while socket resets leave the stack. */
    Sleep(200);
    /* stopReceive; a failed shutdown must still unblock WinDivertRecv (Go
     * calls closeHandle in that case) — the DLL stays loaded until all
     * threads have left the driver. */
    {
        char serr[1024];
        serr[0] = 0;
        if (divert_driver_stop_receive(rc.driver, serr, sizeof(serr)) != 0) {
            divert_driver_close_handle(rc.driver);
            EnterCriticalSection(&rc.fail_mu);
            if (!rc.has_fail) {
                snprintf(rc.fail_err, sizeof(rc.fail_err), "%s", serr);
                rc.has_fail = true;
            } else {
                char joined[2048];
                snprintf(joined, sizeof(joined), "%s\n%s", rc.fail_err, serr);
                snprintf(rc.fail_err, sizeof(rc.fail_err), "%s", joined);
            }
            LeaveCriticalSection(&rc.fail_mu);
        }
    }
    if (recv_th) { WaitForSingleObject(recv_th, INFINITE); CloseHandle(recv_th); }
    for (int i = 0; i < 4; i++)
        if (workers[i]) { WaitForSingleObject(workers[i], INFINITE); CloseHandle(workers[i]); }
    if (janitor_th) { WaitForSingleObject(janitor_th, INFINITE); CloseHandle(janitor_th); }
    udp_free(rc.udp);
    divert_router_free(rc.router);
    divert_matcher_free(rc.matcher);
    divert_flow_table_free(rc.table);
    divert_driver_close(rc.driver, p->dll_dir);
    rc.driver = NULL;
    {
        int rc_fail;
        EnterCriticalSection(&rc.fail_mu);
        rc_fail = rc.has_fail ? -1 : 0;
        if (rc_fail) set_err(err, errlen, "%s", rc.fail_err);
        LeaveCriticalSection(&rc.fail_mu);
        DeleteCriticalSection(&rc.fail_mu);
        CloseHandle(rc.fail_event);
        CloseHandle(rc.relay_cancel);
        return rc_fail;
    }

cleanup_no_run:
    DeleteCriticalSection(&rc.fail_mu);
    CloseHandle(rc.fail_event);
    CloseHandle(rc.relay_cancel);
    return -1;
}
