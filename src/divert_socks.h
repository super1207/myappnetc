#ifndef MYAPPNETC_DIVERT_SOCKS_H
#define MYAPPNETC_DIVERT_SOCKS_H

#include "divert.h"
#include "sockutil.h"

SOCKET divert_dial_socks_host(HANDLE cancel, const char *proxy, const char *host,
                              const AddrPort *target, int timeout_ms, char *err, size_t errlen);

SOCKET divert_dial_socks(HANDLE cancel_event, const char *proxy, const AddrPort *target,
                         int timeout_ms, char *err, size_t errlen);

void divert_reset_tcp(SOCKET s);

#endif
