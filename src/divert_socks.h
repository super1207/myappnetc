#ifndef MYAPPNETC_DIVERT_SOCKS_H
#define MYAPPNETC_DIVERT_SOCKS_H

#include "divert.h"
#include "sockutil.h"

/* Engine default SOCKS5 dial (socks.go dialSOCKS). Returns socket or INVALID_SOCKET. */
SOCKET divert_dial_socks(HANDLE cancel_event, const char *proxy, const AddrPort *target,
                         int timeout_ms, char *err, size_t errlen);

/* Engine relayTCP: both directions with half-close; cancel/error mark both
 * sockets for reset. Returns 0 or -1 with err (first error). Does not close
 * either socket; owners close once (equivalent to Go's defer closes). */
int divert_relay_tcp(HANDLE cancel_event, SOCKET a, SOCKET b, char *err, size_t errlen);

void divert_reset_tcp(SOCKET s);

#endif
