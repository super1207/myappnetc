#ifndef MYAPPNETC_DIVERT_INTERNAL_H
#define MYAPPNETC_DIVERT_INTERNAL_H

#include "divert.h"
#include "divert_targets.h"

typedef struct DivertCompiledRoute {
    char *name;
    StrList apps;          /* normalized apps for matches() */
    DivertTargetSet targets;
    DivertHandlerFn handler;
    void *handler_ctx;
} DivertCompiledRoute;

struct DivertProxy {
    /* normalized config (snapshot) */
    StrList apps;
    DivertTargetRule *targets;   /* snapshot rules (for log %v rendering) */
    size_t ntargets;
    DivertTargetSet target_set;  /* compiled cfg.targets */
    DivertCompiledRoute *routes; /* compiled routes (routes mode) */
    size_t nroutes;
    char *socks5;
    uint16_t relay_port;
    int connect_timeout_seconds;
    int max_connections;
    /* options */
    char *dll_dir;
    DivertHandlerFn handler;     /* default single handler (custom or built-in socks) */
    void *handler_ctx;
    void *default_handler_ctx;   /* owned ctx for built-in socks handler, if any */
    DivertLogFn logger;
    void *logger_ctx;
    HANDLE ready_event;
    HANDLE cancel_event;
    volatile LONG started;
};

extern const char *const DIVERT_LOG_READY;
extern const char *const DIVERT_LOG_ROUTE;
extern const char *const DIVERT_LOG_CLOSED;
extern const char *const DIVERT_LOG_BYPASSED;

/* Log helpers used by run loop: render %v args then call logger. */
void divert_log_ready(DivertProxy *p);
void divert_log_route_conn(DivertProxy *p, const char *route, const AddrPort *local, const AddrPort *remote);
void divert_log_closed(DivertProxy *p, const AddrPort *remote, const char *err);
void divert_log_bypassed(DivertProxy *p, const uint64_t counts[5]);

/* selectRoute(path, remote) on normalized proxy config. Returns route name
 * borrowed from proxy ("default", route name, or ""). */
const char *divert_select_route_internal(DivertProxy *p, const char *path, const AddrPort *remote);
/* Config.matches(path) with normalized apps (single-route mode helper). */
bool divert_apps_match(const StrList *apps, const char *path);

/* handleRoute: dispatch + close/reset semantics. conn ownership taken. */
int divert_handle_route(DivertProxy *p, HANDLE cancel_event, SOCKET conn,
                        const AddrPort *target, const char *route,
                        char *err, size_t errlen);

/* Engine run loop (divert_run.c). */
int divert_run_internal(DivertProxy *p, char *err, size_t errlen);

#endif
