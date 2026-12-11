#include "divert_internal.h"
#include "divert_driver.h"
#include "divert_packet.h"
#include "divert_flows.h"
#include "divert_routing.h"
#include "divert_owner.h"
#include "divert_socks.h"
#include "sockutil.h"
#include <string.h>
#include <stdio.h>

const char *divert_proxy_select_route(void *ctx, const char *path, const AddrPort *remote);

typedef struct {
    DivertProxy *proxy;
    DivertDriver *driver;
    DivertFlowTable *table;
    DivertRouter *router;
    DivertProcessMatcher *matcher;
    HANDLE relay_cancel;     /* set when run loop ends */
    HANDLE fail_event;
    CRITICAL_SECTION fail_mu;
    char fail_err[1024];
    bool has_fail;
    /* handler waitgroup */
    CRITICAL_SECTION wg_mu;
    CONDITION_VARIABLE wg_cond;
    LONG handlers_alive;
} RunCtx;

typedef struct {
    RunCtx *run;
    SOCKET conn;
    DivertFlow *flow;
} HandlerJob;

static void run_fail(RunCtx *rc, const char *err) {
    EnterCriticalSection(&rc->fail_mu);
    if (!rc->has_fail) {
        snprintf(rc->fail_err, sizeof(rc->fail_err), "%s", err);
        rc->has_fail = true;
        SetEvent(rc->fail_event);
    }
    LeaveCriticalSection(&rc->fail_mu);
}

static void wg_add(RunCtx *rc) {
    EnterCriticalSection(&rc->wg_mu);
    rc->handlers_alive++;
    LeaveCriticalSection(&rc->wg_mu);
}
static void wg_done(RunCtx *rc) {
    EnterCriticalSection(&rc->wg_mu);
    rc->handlers_alive--;
    if (rc->handlers_alive == 0) WakeAllConditionVariable(&rc->wg_cond);
    LeaveCriticalSection(&rc->wg_mu);
}
static void wg_wait(RunCtx *rc) {
    EnterCriticalSection(&rc->wg_mu);
    while (rc->handlers_alive > 0)
        SleepConditionVariableCS(&rc->wg_cond, &rc->wg_mu, INFINITE);
    LeaveCriticalSection(&rc->wg_mu);
}

static int owner_fn(void *ctx, const DivertTuple *key, char **route_out,
                    char *err, size_t errlen) {
    RunCtx *rc = (RunCtx *)ctx;
    return divert_matcher_matches(rc->matcher, key, route_out, err, errlen);
}

static DWORD WINAPI handler_thread(LPVOID arg) {
    HandlerJob *job = (HandlerJob *)arg;
    RunCtx *rc = job->run;
    DivertTuple orig = divert_flow_original(job->flow);
    const char *route = divert_flow_route(job->flow);
    char route_copy[256];
    snprintf(route_copy, sizeof(route_copy), "%s", route);
    char err[1024];
    err[0] = 0;
    int hrc = divert_handle_route(rc->proxy, rc->relay_cancel, job->conn,
                                  &orig.remote, route_copy, err, sizeof(err));
    if (hrc != 0 && WaitForSingleObject(rc->relay_cancel, 0) != WAIT_OBJECT_0)
        divert_log_closed(rc->proxy, &orig.remote, err);
    divert_flow_release(rc->table, job->flow);
    wg_done(rc);
    free(job);
    return 0;
}

typedef struct {
    RunCtx *run;
    SOCKET listener;
    HANDLE accepts_done; /* unused placeholder */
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
            getpeername(conn, (struct sockaddr *)&ra, &rl);
            getsockname(conn, (struct sockaddr *)&la, &ll);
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
        HandlerJob *hj = xmalloc(sizeof(*hj));
        hj->run = rc;
        hj->conn = conn;
        hj->flow = f;
        wg_add(rc);
        HANDLE th = CreateThread(NULL, 0, handler_thread, hj, 0, NULL);
        if (!th) {
            /* spawn failure: release and reset */
            wg_done(rc);
            divert_reset_tcp(conn);
            divert_flow_release(rc->table, f);
            free(hj);
            continue;
        }
        CloseHandle(th);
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
        divert_router_process(rc->router, buf, n, &addr);
    }
}

static DWORD WINAPI worker_thread(LPVOID arg) {
    RunCtx *rc = (RunCtx *)arg;
    for (;;) {
        DivertOwnerJob *job = divert_router_next_job(rc->router);
        if (!job) return 0;
        divert_router_resolve(rc->router, job);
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
        divert_router_expire(rc->router, now);
        if (now < next_maintenance) continue;
        next_maintenance = now + 1000;
        uint64_t counts[5];
        divert_router_take_fallbacks(rc->router, counts);
        bool any = false;
        for (int i = 0; i < 5; i++) if (counts[i]) any = true;
        if (any) divert_log_bypassed(rc->proxy, counts);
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
    rc.relay_cancel = CreateEventA(NULL, TRUE, FALSE, NULL);
    InitializeCriticalSection(&rc.fail_mu);
    InitializeCriticalSection(&rc.wg_mu);
    InitializeConditionVariable(&rc.wg_cond);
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
        rc.driver = divert_driver_open(p->dll_dir, filter, lerr, sizeof(lerr));
        free(filter);
        if (!rc.driver) {
            set_err(err, errlen, "%s", lerr);
            closesocket(listeners[0]);
            closesocket(listeners[1]);
            goto cleanup_no_run;
        }
    }
    rc.table = divert_flow_table_new(p->relay_port, p->max_connections);
    rc.matcher = divert_matcher_new(divert_proxy_select_route, p);
    {
        RunCtx *ctx_for_router = &rc;
        (void)ctx_for_router;
    }
    rc.router = divert_router_new(&p->target_set, rc.table, owner_fn, &rc, inject_adapter, &rc);
    HANDLE accepts[2] = {NULL, NULL};
    AcceptJob ajobs[2];
    for (int i = 0; i < 2; i++) {
        ajobs[i].run = &rc;
        ajobs[i].listener = listeners[i];
        ajobs[i].accepts_done = NULL;
        accepts[i] = CreateThread(NULL, 0, accept_thread, &ajobs[i], 0, NULL);
    }
    HANDLE workers[4] = {NULL, NULL, NULL, NULL};
    for (int i = 0; i < 4; i++)
        workers[i] = CreateThread(NULL, 0, worker_thread, &rc, 0, NULL);
    RecvJob rjob;
    rjob.run = &rc;
    HANDLE recv_th = CreateThread(NULL, 0, recv_thread, &rjob, 0, NULL);
    HANDLE janitor_th = CreateThread(NULL, 0, janitor_thread, &rc, 0, NULL);
    SetEvent(p->ready_event);
    divert_log_ready(p);
    /* wait for cancel or fatal failure */
    {
        HANDLE waits[2] = {p->cancel_event, rc.fail_event};
        WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    }
    SetEvent(rc.relay_cancel);
    divert_router_stop(rc.router);
    divert_flow_stop(rc.table);
    closesocket(listeners[0]);
    closesocket(listeners[1]);
    for (int i = 0; i < 2; i++)
        if (accepts[i]) { WaitForSingleObject(accepts[i], INFINITE); CloseHandle(accepts[i]); }
    wg_wait(&rc);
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
    divert_router_free(rc.router);
    divert_matcher_free(rc.matcher);
    divert_flow_table_free(rc.table);
    divert_driver_close(rc.driver);
    rc.driver = NULL;
    {
        int rc_fail;
        EnterCriticalSection(&rc.fail_mu);
        rc_fail = rc.has_fail ? -1 : 0;
        if (rc_fail) set_err(err, errlen, "%s", rc.fail_err);
        LeaveCriticalSection(&rc.fail_mu);
        DeleteCriticalSection(&rc.fail_mu);
        DeleteCriticalSection(&rc.wg_mu);
        CloseHandle(rc.fail_event);
        CloseHandle(rc.relay_cancel);
        return rc_fail;
    }

cleanup_no_run:
    DeleteCriticalSection(&rc.fail_mu);
    DeleteCriticalSection(&rc.wg_mu);
    CloseHandle(rc.fail_event);
    CloseHandle(rc.relay_cancel);
    return -1;
}
