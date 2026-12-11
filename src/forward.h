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
    DivertLogFn logger;
    void *logger_ctx;
} Forwarder;

Forwarder *forwarder_new(const char *socks5, const DomainMatcher *domains, int timeout_ms);
void forwarder_set_logger(Forwarder *f, DivertLogFn logger, void *logger_ctx);
void forwarder_free(Forwarder *f);
/* DivertHandlerFn-compatible entry. */
int forwarder_handle(void *ctx, HANDLE cancel_event, SOCKET conn,
                     const AddrPort *target, char *err, size_t errlen);

/* Test helpers mirroring readAndSniff / dialSOCKS5 (forward.go). */
int read_and_sniff(SOCKET conn, int timeout_ms, uint8_t **prefix_out, size_t *len_out,
                   char **host_out, char *err, size_t errlen);
int read_and_sniff_cancel(HANDLE cancel_event, SOCKET conn, int timeout_ms,
                          uint8_t **prefix_out, size_t *len_out,
                          char **host_out, char *err, size_t errlen);
SOCKET forward_dial_socks5(HANDLE cancel_event, const char *socks5, const char *host,
                           const AddrPort *target, int timeout_ms, char *err, size_t errlen);

#endif
