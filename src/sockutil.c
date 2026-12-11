#include "sockutil.h"
#include <string.h>
#include <stdio.h>

static volatile LONG g_started = 0;

void sock_init_once(void) {
    if (InterlockedExchange(&g_started, 1) == 0) {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
}
bool sock_valid(SOCKET s) { return s != INVALID_SOCKET; }

void reset_tcp(SOCKET s) {
    if (s == INVALID_SOCKET) return;
    struct { u_short l_onoff; u_short l_linger; } lo;
    lo.l_onoff = 1;
    lo.l_linger = 0;
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lo, sizeof(lo));
    closesocket(s);
}

bool sock_is_timeout(int wsa_err) { return wsa_err == WSAETIMEDOUT; }

void sock_format_error(char *err, size_t errlen, int wsa_err) {
    /* Winsock error text via FormatMessage */
    char msg[512];
    msg[0] = 0;
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, (DWORD)wsa_err, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                             msg, (DWORD)sizeof(msg), NULL);
    if (n == 0) snprintf(msg, sizeof(msg), "winsock error %d", wsa_err);
    else {
        while (n > 0 && (msg[n - 1] == '\r' || msg[n - 1] == '\n' || msg[n - 1] == '.')) msg[--n] = 0;
    }
    set_err(err, errlen, "%s", msg);
}

int write_full(SOCKET s, const void *buf, size_t len, char *err, size_t errlen) {
    const char *p = (const char *)buf;
    while (len > 0) {
        int n = send(s, p, (int)len, 0);
        if (n == SOCKET_ERROR) {
            sock_format_error(err, errlen, WSAGetLastError());
            return -1;
        }
        if (n == 0) { set_err(err, errlen, "short write"); return -1; }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int read_full(SOCKET s, void *buf, size_t len, char *err, size_t errlen) {
    char *p = (char *)buf;
    while (len > 0) {
        int n = recv(s, p, (int)len, 0);
        if (n == 0) { set_err(err, errlen, "EOF"); return -1; }
        if (n == SOCKET_ERROR) {
            sock_format_error(err, errlen, WSAGetLastError());
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int sock_read_full_deadline(SOCKET s, void *buf, size_t len, HANDLE cancel_event,
                            int64_t deadline_ms, char *err, size_t errlen) {
    char *p = (char *)buf;
    while (len > 0) {
        if (cancel_event && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
            set_err(err, errlen, "context canceled");
            return -1;
        }
        int64_t remain = deadline_ms - now_ms();
        if (remain <= 0) { set_err(err, errlen, "i/o timeout"); return -1; }
        DWORD slice = (DWORD)(remain > 100 ? 100 : remain);
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&slice, sizeof(slice));
        int n = recv(s, p, (int)len, 0);
        if (n == 0) { set_err(err, errlen, "EOF"); return -1; }
        if (n == SOCKET_ERROR) {
            int wsa = WSAGetLastError();
            if (wsa == WSAETIMEDOUT) continue; /* slice expired; loop rechecks deadline */
            sock_format_error(err, errlen, wsa);
            return -1;
        }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

int sock_write_full_deadline(SOCKET s, const void *buf, size_t len, HANDLE cancel_event,
                             int64_t deadline_ms, char *err, size_t errlen) {
    const char *p = (const char *)buf;
    while (len > 0) {
        if (cancel_event && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
            set_err(err, errlen, "context canceled");
            return -1;
        }
        int64_t remain = deadline_ms - now_ms();
        if (remain <= 0) { set_err(err, errlen, "i/o timeout"); return -1; }
        DWORD slice = (DWORD)(remain > 100 ? 100 : remain);
        setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&slice, sizeof(slice));
        int n = send(s, p, (int)len, 0);
        if (n == SOCKET_ERROR) {
            int wsa = WSAGetLastError();
            if (wsa == WSAETIMEDOUT || wsa == WSAEWOULDBLOCK) continue;
            sock_format_error(err, errlen, wsa);
            return -1;
        }
        if (n == 0) { set_err(err, errlen, "short write"); return -1; }
        p += n;
        len -= (size_t)n;
    }
    return 0;
}

void sock_set_timeouts(SOCKET s, int recv_ms, int send_ms) {
    DWORD rv = recv_ms < 0 ? 0 : (DWORD)recv_ms;
    DWORD sv = send_ms < 0 ? 0 : (DWORD)send_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rv, sizeof(rv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&sv, sizeof(sv));
}

SOCKET dial_addrport(const AddrPort *target, HANDLE cancel_event, int64_t deadline_ms,
                     char *err, size_t errlen) {
    sock_init_once();
    int fam = target->addr.family == 6 ? AF_INET6 : AF_INET;
    SOCKET s = socket(fam, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        sock_format_error(err, errlen, WSAGetLastError());
        return INVALID_SOCKET;
    }
    /* nonblocking connect + select slices so cancel/deadline are honored */
    u_long mode = 1;
    ioctlsocket(s, FIONBIO, &mode);
    struct sockaddr_storage sa;
    int salen;
    memset(&sa, 0, sizeof(sa));
    if (fam == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)&sa;
        in->sin_family = AF_INET;
        memcpy(&in->sin_addr, target->addr.bytes, 4);
        in->sin_port = htons(target->port);
        salen = sizeof(*in);
    } else {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&sa;
        in6->sin6_family = AF_INET6;
        memcpy(&in6->sin6_addr, target->addr.bytes, 16);
        in6->sin6_port = htons(target->port);
        salen = sizeof(*in6);
    }
    int rc = connect(s, (struct sockaddr *)&sa, salen);
    if (rc == 0) {
        mode = 0;
        ioctlsocket(s, FIONBIO, &mode);
        return s;
    }
    int wsa = WSAGetLastError();
    if (wsa != WSAEWOULDBLOCK) {
        sock_format_error(err, errlen, wsa);
        closesocket(s);
        return INVALID_SOCKET;
    }
    for (;;) {
        if (cancel_event && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
            set_err(err, errlen, "context canceled");
            closesocket(s);
            return INVALID_SOCKET;
        }
        int64_t remain = deadline_ms - now_ms();
        if (remain <= 0) {
            set_err(err, errlen, "dial tcp: i/o timeout");
            closesocket(s);
            return INVALID_SOCKET;
        }
        fd_set wf;
        FD_ZERO(&wf);
        FD_SET(s, &wf);
        struct timeval tv;
        long slice = remain > 100 ? 100 : (long)remain;
        tv.tv_sec = (long)(slice / 1000);
        tv.tv_usec = (long)((slice % 1000) * 1000);
        int sel = select(0, NULL, &wf, NULL, &tv);
        if (sel == SOCKET_ERROR) {
            sock_format_error(err, errlen, WSAGetLastError());
            closesocket(s);
            return INVALID_SOCKET;
        }
        if (sel > 0) break;
    }
    int so_err = 0;
    int slen = sizeof(so_err);
    if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&so_err, &slen) == 0 && so_err != 0) {
        sock_format_error(err, errlen, so_err);
        closesocket(s);
        return INVALID_SOCKET;
    }
    mode = 0;
    ioctlsocket(s, FIONBIO, &mode);
    return s;
}
