#ifndef MYAPPNETC_DIVERT_SOCKS_H
#define MYAPPNETC_DIVERT_SOCKS_H

#include "divert.h"
#include "sockutil.h"

SOCKET divert_dial_socks(HANDLE cancel_event, const char *proxy, const AddrPort *target,
                         int timeout_ms, char *err, size_t errlen);

void divert_reset_tcp(SOCKET s);

SOCKET divert_associate(HANDLE cancel, const char *proxy, AddrPort *relay, char *err, size_t len);
#endif
