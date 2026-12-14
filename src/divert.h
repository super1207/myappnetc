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

/* Successful setup transfers the upstream socket and optional owned prefix. */
typedef struct {
    SOCKET upstream;
    bool proxied;
    const char *app; /* Borrowed from the claimed flow until relay_close. */
    char *host; /* Owned until relay_close, including failed setup. */
    uint8_t *prefix;
    size_t len;
} DivertStream;
typedef int (*DivertHandlerFn)(void *ctx, HANDLE cancel_event, SOCKET conn,
                               const AddrPort *target, DivertStream *stream,
                               char *err, size_t errlen);
typedef void (*DivertLogFn)(void *ctx, const char *message);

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
    int16_t windivert_priority;
} DivertOptions;

void divert_target_rule_init(DivertTargetRule *r);
void divert_target_rule_free(DivertTargetRule *r);
/* Process-wide payload totals, indexed by upload and download. */
void divert_traffic_totals(uint64_t bytes[2]);
void divert_config_init(DivertConfig *c);
void divert_config_free(DivertConfig *c);
void divert_config_copy(DivertConfig *dst, const DivertConfig *src);
int divert_config_load_file(const char *path, DivertConfig *out, char *err, size_t errlen);

int divert_validate_endpoints(const StrList *apps, const char *socks5, uint16_t relay_port,
                              char *err, size_t errlen);

/* divert_new: validates + snapshots config; opens no sockets/driver.
 * Returns NULL and fills err on failure. */
DivertProxy *divert_new(const DivertConfig *cfg, const DivertOptions *opts, char *err, size_t errlen);
void divert_free(DivertProxy *p);
/* Blocks until cancel (divert_cancel) or fatal error. Returns 0 ok, -1 with err.
 * A proxy can run once; second run fails with "app-divert Proxy can only run once"-equivalent. */
int divert_run(DivertProxy *p, char *err, size_t errlen);
HANDLE divert_ready_event(DivertProxy *p);  /* signaled once listeners+loops started */
void divert_cancel(DivertProxy *p);

#endif
