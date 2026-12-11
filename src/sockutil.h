#ifndef MYAPPNETC_SOCKUTIL_H
#define MYAPPNETC_SOCKUTIL_H

#include "util.h"
#include "netaddr.h"
#include <winsock2.h>
#include <ws2tcpip.h>

void sock_init_once(void); /* WSAStartup (idempotent) */
bool sock_valid(SOCKET s);
void reset_tcp(SOCKET s); /* linger-0 close (RST) */
int write_full(SOCKET s, const void *buf, size_t len, char *err, size_t errlen);
int read_full(SOCKET s, void *buf, size_t len, char *err, size_t errlen);
void sock_set_timeouts(SOCKET s, int recv_ms, int send_ms); /* -1 = infinite (default) */
/* Dial a numeric AddrPort. cancel_event may be NULL. timeout_ms deadline for connect. */
SOCKET dial_addrport(const AddrPort *target, HANDLE cancel_event, int64_t deadline_ms,
                     char *err, size_t errlen);
/* Read/write honoring a monotonic deadline and cancel event (100 ms slices). */
int sock_read_full_deadline(SOCKET s, void *buf, size_t len, HANDLE cancel_event,
                            int64_t deadline_ms, char *err, size_t errlen);
int sock_write_full_deadline(SOCKET s, const void *buf, size_t len, HANDLE cancel_event,
                             int64_t deadline_ms, char *err, size_t errlen);
/* Format a Go-style socket error into err (appended to prefix if given via caller). */
void sock_format_error(char *err, size_t errlen, int wsa_err);
bool sock_is_timeout(int wsa_err);

#endif
