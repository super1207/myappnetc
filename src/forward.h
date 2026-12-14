#ifndef MYAPPNETC_FORWARD_H
#define MYAPPNETC_FORWARD_H

#include "util.h"
#include "netaddr.h"
#include "domain.h"
#include "sockutil.h"
#include "divert.h"

#define MAX_SNIFF_BYTES (16 * 1024)

typedef struct {
    char *socks5;
    DomainMatcher domains;
    int timeout_ms;
    bool allow_unknown_direct;
    volatile LONG *debug_mode; /* Manager outlives its forwarding sessions. */
    DivertLogFn logger;
    void *logger_ctx;
} Forwarder;

Forwarder *forwarder_new(const char *socks5, const DomainMatcher *domains, int timeout_ms);
void forwarder_set_logger(Forwarder *f, DivertLogFn logger, void *logger_ctx);
void forwarder_free(Forwarder *f);
/* DivertHandlerFn-compatible entry. */
int forwarder_handle(void *ctx, HANDLE cancel_event, SOCKET conn,
                     const AddrPort *target, DivertStream *stream, char *err, size_t errlen);

#endif
