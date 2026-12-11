#include "divert_socks.h"
#include <string.h>
#include <stdio.h>

void divert_reset_tcp(SOCKET s) { reset_tcp(s); }

/* Mark for RST (linger 0) and wake blocked copies without closing: the socket
 * owner performs the single closesocket (with linger 0 -> RST) after relay. */
static void sock_mark_reset(SOCKET s) {
    struct { u_short l_onoff; u_short l_linger; } lo;
    lo.l_onoff = 1;
    lo.l_linger = 0;
    setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&lo, sizeof(lo));
    shutdown(s, SD_BOTH);
}

static void format_byte_slice(char *out, size_t outlen, const uint8_t *b, size_t n) {
    StrBuf sb; sb_init(&sb);
    sb_putc(&sb, '[');
    for (size_t i = 0; i < n; i++) sb_printf(&sb, "%s%u", i ? " " : "", b[i]);
    sb_putc(&sb, ']');
    char *s = sb_finish(&sb);
    snprintf(out, outlen, "%s", s);
    free(s);
}

SOCKET divert_dial_socks(HANDLE cancel_event, const char *proxy, const AddrPort *target,
                         int timeout_ms, char *err, size_t errlen) {
    AddrPort proxy_ap;
    if (!addrport_parse(proxy, &proxy_ap)) {
        set_err(err, errlen, "dial tcp: address %s: missing port in address", proxy);
        return INVALID_SOCKET;
    }
    int64_t deadline = now_ms() + timeout_ms;
    SOCKET conn = dial_addrport(&proxy_ap, cancel_event, deadline, err, errlen);
    if (conn == INVALID_SOCKET) return INVALID_SOCKET;
    bool ok = false;
    SOCKET result = INVALID_SOCKET;
    do {
        static const uint8_t greeting[3] = {5, 1, 0};
        if (sock_write_full_deadline(conn, greeting, 3, cancel_event, deadline, err, errlen) != 0) break;
        uint8_t reply[2];
        if (sock_read_full_deadline(conn, reply, 2, cancel_event, deadline, err, errlen) != 0) break;
        if (reply[0] != 5 || reply[1] != 0) {
            char bs[32];
            format_byte_slice(bs, sizeof(bs), reply, 2);
            set_err(err, errlen, "SOCKS5 server must accept NOAUTH, got %s", bs);
            break;
        }
        uint8_t kind = target->addr.family == 4 ? 1 : 4;
        int alen = target->addr.family == 4 ? 4 : 16;
        uint8_t request[4 + 16 + 2];
        request[0] = 5; request[1] = 1; request[2] = 0; request[3] = kind;
        memcpy(request + 4, target->addr.bytes, (size_t)alen);
        request[4 + alen] = (uint8_t)(target->port >> 8);
        request[5 + alen] = (uint8_t)(target->port & 0xFF);
        if (sock_write_full_deadline(conn, request, (size_t)(6 + alen), cancel_event, deadline, err, errlen) != 0) break;
        uint8_t h[4];
        if (sock_read_full_deadline(conn, h, 4, cancel_event, deadline, err, errlen) != 0) break;
        if (h[0] != 5 || h[1] != 0 || h[2] != 0) {
            char bs[64];
            format_byte_slice(bs, sizeof(bs), h, 4);
            set_err(err, errlen, "SOCKS5 CONNECT failed: %s", bs);
            break;
        }
        int n = 0;
        if (h[3] == 1) n = 4;
        else if (h[3] == 4) n = 16;
        else if (h[3] == 3) {
            uint8_t sz;
            if (sock_read_full_deadline(conn, &sz, 1, cancel_event, deadline, err, errlen) != 0) break;
            n = sz;
        } else {
            set_err(err, errlen, "invalid SOCKS5 address type %u", h[3]);
            break;
        }
        {
            uint8_t discard[512];
            int remain = n + 2;
            bool bad = false;
            while (remain > 0) {
                int chunk = remain > (int)sizeof(discard) ? (int)sizeof(discard) : remain;
                if (sock_read_full_deadline(conn, discard, (size_t)chunk, cancel_event, deadline, err, errlen) != 0) { bad = true; break; }
                remain -= chunk;
            }
            if (bad) break;
        }
        ok = true;
        result = conn;
    } while (0);
    if (!ok) closesocket(conn);
    /* clear slice timeouts */
    if (ok) sock_set_timeouts(conn, -1, -1);
    return result;
}

/* ---- relay core (shared shape with forward.c relay, mode differs) ---- */
typedef struct {
    SOCKET dst, src;
    HANDLE done_event;
    HANDLE cancel_event;
    int result;      /* 0 ok, -1 error */
    char errmsg[512];
} CopyJob;

static DWORD WINAPI copy_thread(LPVOID arg) {
    CopyJob *job = (CopyJob *)arg;
    uint8_t buf[32768];
    int rc = 0;
    DWORD recv_timeout = 100;
    setsockopt(job->src, SOL_SOCKET, SO_RCVTIMEO, (const char *)&recv_timeout,
               sizeof(recv_timeout));
    for (;;) {
        int n = recv(job->src, (char *)buf, sizeof(buf), 0);
        if (n == 0) break; /* EOF */
        if (n == SOCKET_ERROR) {
            int wsa = WSAGetLastError();
            if (wsa == WSAETIMEDOUT) {
                if (job->cancel_event && WaitForSingleObject(job->cancel_event, 0) == WAIT_OBJECT_0) {
                    snprintf(job->errmsg, sizeof(job->errmsg), "operation cancelled");
                    rc = -1;
                    break;
                }
                continue;
            }
            sock_format_error(job->errmsg, sizeof(job->errmsg), wsa);
            rc = -1;
            break;
        }
        if (write_full(job->dst, buf, (size_t)n, job->errmsg, sizeof(job->errmsg)) != 0) {
            rc = -1;
            break;
        }
    }
    if (rc == 0) {
        if (shutdown(job->dst, SD_SEND) == SOCKET_ERROR) {
            /* Go: err = dst.CloseWrite(); keep as error only if it is not a
             * benign already-closed peer. Mirror Go by reporting it. */
            sock_format_error(job->errmsg, sizeof(job->errmsg), WSAGetLastError());
            rc = -1;
        }
    }
    job->result = rc;
    SetEvent(job->done_event);
    return 0;
}

int divert_relay_tcp(HANDLE cancel_event, SOCKET a, SOCKET b, char *err, size_t errlen) {
    CopyJob job_ab, job_ba;
    memset(&job_ab, 0, sizeof(job_ab));
    memset(&job_ba, 0, sizeof(job_ba));
    job_ab.dst = b; job_ab.src = a;
    job_ba.dst = a; job_ba.src = b;
    job_ab.cancel_event = cancel_event;
    job_ba.cancel_event = cancel_event;
    job_ab.done_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    job_ba.done_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE tha = CreateThread(NULL, 0, copy_thread, &job_ab, 0, NULL);
    HANDLE thb = CreateThread(NULL, 0, copy_thread, &job_ba, 0, NULL);
    bool has_cancel = cancel_event != NULL;
    bool first_seen = false;
    int first_result = 0;
    char first_err[512];
    first_err[0] = 0;
    bool ab_done = false, ba_done = false;
    while (!ab_done || !ba_done) {
        HANDLE waits[3];
        int nw = 0;
        int cancel_idx = -1, done_ab_idx = -1, done_ba_idx = -1;
        if (has_cancel) { cancel_idx = nw; waits[nw++] = cancel_event; }
        if (!ab_done) { done_ab_idx = nw; waits[nw++] = job_ab.done_event; }
        if (!ba_done) { done_ba_idx = nw; waits[nw++] = job_ba.done_event; }
        DWORD w = WaitForMultipleObjects(nw, waits, FALSE, INFINITE);
        if (w == WAIT_FAILED) break;
        if (cancel_idx >= 0 && (int)w == cancel_idx) {
            /* context canceled: reset both (Go AfterFunc), then stop watching it */
            sock_mark_reset(a);
            sock_mark_reset(b);
            has_cancel = false;
            continue;
        }
        if (done_ab_idx >= 0 && (int)w == done_ab_idx && !ab_done) {
            ab_done = true;
            if (!first_seen) {
                first_seen = true;
                first_result = job_ab.result;
                snprintf(first_err, sizeof(first_err), "%s", job_ab.errmsg);
                if (first_result != 0) { sock_mark_reset(a); sock_mark_reset(b); }
            }
        }
        if (done_ba_idx >= 0 && (int)w == done_ba_idx && !ba_done) {
            ba_done = true;
            if (!first_seen) {
                first_seen = true;
                first_result = job_ba.result;
                snprintf(first_err, sizeof(first_err), "%s", job_ba.errmsg);
                if (first_result != 0) { sock_mark_reset(a); sock_mark_reset(b); }
            }
        }
    }
    if (tha) { WaitForSingleObject(tha, INFINITE); CloseHandle(tha); }
    if (thb) { WaitForSingleObject(thb, INFINITE); CloseHandle(thb); }
    CloseHandle(job_ab.done_event);
    CloseHandle(job_ba.done_event);
    /* Owners close both sockets once (Go relayTCP defers close both; our
     * callers close with equivalent effect, avoiding double-close). */
    if (first_result != 0) {
        set_err(err, errlen, "%s", first_err[0] ? first_err : "relay error");
        return -1;
    }
    /* second error if first was ok */
    if (job_ab.result != 0) { set_err(err, errlen, "%s", job_ab.errmsg); return -1; }
    if (job_ba.result != 0) { set_err(err, errlen, "%s", job_ba.errmsg); return -1; }
    return 0;
}
