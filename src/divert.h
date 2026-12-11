#ifndef MYAPPNETC_DIVERT_H
#define MYAPPNETC_DIVERT_H

#include "util.h"
#include "netaddr.h"
#include <winsock2.h>

/* C port of github.com/bnkrr/app-divert: per-application TCP diversion for
 * Windows x64 via official WinDivert 2.2 -> local TCP relay -> SOCKS5 or a
 * custom handler. Cancellation is an explicit HANDLE event (the Go ctx). */

typedef struct DivertTargetRule {
    StrList ips;    /* literal IPs / CIDRs */
    StrList ports;  /* decimal ports or "a-b" ranges */
} DivertTargetRule;

typedef struct DivertConfig {
    StrList apps;
    DivertTargetRule *targets;
    size_t ntargets;
    char *socks5;
    uint16_t relay_port;         /* 0 -> 34010 in New/LoadConfig normalization */
    int connect_timeout_seconds; /* 0 -> 10 */
    int max_connections;         /* 0 -> 4096 */
} DivertConfig;

typedef struct DivertProxy DivertProxy;

/* Handler returns 0 on success; nonzero with err filled (UTF-8) on failure.
 * The engine closes/resets the socket after the handler returns. */
typedef int (*DivertHandlerFn)(void *ctx, HANDLE cancel_event, SOCKET conn,
                               const AddrPort *target, char *err, size_t errlen);

/* Engine log callback. format is one of the canonical Go format strings used
 * by app-divert; args a1.. are pre-rendered substitutions (%v slices already
 * rendered like Go's %v, %d rendered decimal). May be called from many threads. */
typedef void (*DivertLogFn)(void *ctx, const char *format,
                            const char *a1, const char *a2, const char *a3,
                            const char *a4, const char *a5);

typedef struct DivertRoute {
    const char *name;
    StrList apps;
    DivertTargetRule *targets;
    size_t ntargets;
    DivertHandlerFn handler;
    void *handler_ctx;
} DivertRoute;

typedef struct DivertOptions {
    DivertRoute *routes;
    size_t nroutes;
    const char *dll_dir;        /* NULL/"" -> executable directory */
    DivertHandlerFn handler;    /* custom handler (cfg.socks5 must be empty) */
    void *handler_ctx;
    DivertLogFn logger;
    void *logger_ctx;
} DivertOptions;

void divert_target_rule_init(DivertTargetRule *r);
void divert_target_rule_free(DivertTargetRule *r);
void divert_config_init(DivertConfig *c);
void divert_config_free(DivertConfig *c);
void divert_config_copy(DivertConfig *dst, const DivertConfig *src);
int divert_config_load_file(const char *path, DivertConfig *out, char *err, size_t errlen);

/* Go divert.New: validates + snapshots config; opens no sockets/driver.
 * Returns NULL and fills err on failure. */
DivertProxy *divert_new(const DivertConfig *cfg, const DivertOptions *opts, char *err, size_t errlen);
void divert_free(DivertProxy *p);
/* Blocks until cancel (divert_cancel) or fatal error. Returns 0 ok, -1 with err.
 * A proxy can run once; second run fails with "app-divert Proxy can only run once"-equivalent. */
int divert_run(DivertProxy *p, char *err, size_t errlen);
HANDLE divert_ready_event(DivertProxy *p);  /* signaled once listeners+loops started */
HANDLE divert_cancel_event(DivertProxy *p);
void divert_cancel(DivertProxy *p);

/* Test/host introspection (mirrors Go package-private cfg access used by tests):
 * route selected for a process path + remote target, ""/"default"/route name or NULL. */
const char *divert_debug_select_route(DivertProxy *p, const char *process_path, const AddrPort *remote);
bool divert_debug_targets_match(DivertProxy *p, const AddrPort *target);

#endif
