#include "forward.h"
#include "sniff.h"
#include <string.h>
#include <stdio.h>

Forwarder *forwarder_new(const char *socks5, const DomainMatcher *domains, int timeout_ms) {
    Forwarder *f = xmalloc(sizeof(*f));
    f->socks5 = xstrdup(socks5);
    memset(&f->domains, 0, sizeof(f->domains));
    sl_init(&f->domains.exact);
    sl_init(&f->domains.suffixes);
    if (domains) {
        sl_free(&f->domains.exact);
        sl_copy_into(&f->domains.exact, &domains->exact);
        sl_free(&f->domains.suffixes);
        sl_copy_into(&f->domains.suffixes, &domains->suffixes);
    }
    f->timeout_ms = timeout_ms;
    f->logger = NULL;
    f->logger_ctx = NULL;
    return f;
}
void forwarder_set_logger(Forwarder *f, DivertLogFn logger, void *logger_ctx) {
    f->logger = logger;
    f->logger_ctx = logger_ctx;
}
void forwarder_free(Forwarder *f) {
    if (!f) return;
    free(f->socks5);
    domain_matcher_free(&f->domains);
    free(f);
}

/* readAndSniff: consume stream start, return buffered prefix + sniffed host.
 * Deadline spans the whole sniff (Go SetReadDeadline once). */
int read_and_sniff_cancel(HANDLE cancel_event, SOCKET conn, int timeout_ms,
                          uint8_t **prefix_out, size_t *len_out,
                          char **host_out, char *err, size_t errlen) {
    *prefix_out = NULL;
    *len_out = 0;
    *host_out = xstrdup("");
    int64_t deadline = now_ms() + timeout_ms;
    StrBuf prefix; sb_init(&prefix);
    uint8_t chunk[2048];
    while (prefix.len < MAX_SNIFF_BYTES) {
        int want = needed_bytes((const uint8_t *)prefix.data, prefix.len, MAX_SNIFF_BYTES);
        if (want > 0 && (int)prefix.len >= want) break;
        int64_t remain = deadline - now_ms();
        if (remain <= 0) break; /* timeout with whatever we have */
        if (cancel_event && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
            sb_free(&prefix);
            free(*host_out);
            *host_out = NULL;
            set_err(err, errlen, "operation cancelled");
            sock_set_timeouts(conn, -1, -1);
            return -1;
        }
        /* Keep recv interruptible while the manager is stopping. */
        DWORD slice = (DWORD)(remain > 100 ? 100 : remain);
        setsockopt(conn, SOL_SOCKET, SO_RCVTIMEO, (const char *)&slice, sizeof(slice));
        int n = recv(conn, (char *)chunk, sizeof(chunk), 0);
        if (n > 0) sb_putn(&prefix, chunk, (size_t)n);
        if (n == SOCKET_ERROR) {
            int wsa = WSAGetLastError();
            if (wsa == WSAETIMEDOUT) break;
            if (prefix.len == 0) {
                sock_format_error(err, errlen, wsa);
                sb_free(&prefix);
                return -1;
            }
            break;
        }
        if (n == 0) break;
    }
    sock_set_timeouts(conn, -1, -1);
    char *host = sniff_host((const uint8_t *)prefix.data, prefix.len);
    free(*host_out);
    *host_out = host;
    *len_out = prefix.len;
    *prefix_out = (uint8_t *)sb_finish(&prefix);
    return 0;
}

int read_and_sniff(SOCKET conn, int timeout_ms, uint8_t **prefix_out, size_t *len_out,
                   char **host_out, char *err, size_t errlen) {
    return read_and_sniff_cancel(NULL, conn, timeout_ms, prefix_out, len_out,
                                 host_out, err, errlen);
}

/* Forward-version relay: clientReader = prefix bytes then conn. */
typedef struct {
    SOCKET dst;
    SOCKET src;          /* for plain direction */
    const uint8_t *prefix;
    size_t prefix_len;
    bool use_prefix;
    HANDLE done_event;
    HANDLE cancel_event;
    int result;
    char errmsg[512];
} FwdCopyJob;

static DWORD WINAPI fwd_copy_thread(LPVOID arg) {
    FwdCopyJob *job = (FwdCopyJob *)arg;
    int rc = 0;
    if (job->use_prefix && job->prefix_len > 0) {
        if (write_full(job->dst, job->prefix, job->prefix_len, job->errmsg, sizeof(job->errmsg)) != 0)
            rc = -1;
    }
    if (rc == 0) {
        uint8_t buf[32768];
        DWORD recv_timeout = 100;
        setsockopt(job->src, SOL_SOCKET, SO_RCVTIMEO, (const char *)&recv_timeout,
                   sizeof(recv_timeout));
        for (;;) {
            int n = recv(job->src, (char *)buf, sizeof(buf), 0);
            if (n == 0) break;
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
    }
    if (rc == 0 && shutdown(job->dst, SD_SEND) == SOCKET_ERROR) {
        sock_format_error(job->errmsg, sizeof(job->errmsg), WSAGetLastError());
        rc = -1;
    }
    job->result = rc;
    SetEvent(job->done_event);
    return 0;
}

/* forward.go relayTCP: first error closes both (plain close, not reset of the
 * successful direction); returns first error if any. Does not close sockets
 * (caller / engine wrapper owns them, matching Go defer closes in handle()). */
static int relay_tcp_fwd(HANDLE cancel_event, SOCKET client, SOCKET upstream,
                         const uint8_t *prefix, size_t prefix_len, bool use_prefix,
                         char *err, size_t errlen) {
    FwdCopyJob up, down;
    memset(&up, 0, sizeof(up));
    memset(&down, 0, sizeof(down));
    up.dst = upstream; up.src = client; up.prefix = prefix; up.prefix_len = prefix_len; up.use_prefix = use_prefix;
    down.dst = client; down.src = upstream;
    up.cancel_event = cancel_event;
    down.cancel_event = cancel_event;
    up.done_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    down.done_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE thu = CreateThread(NULL, 0, fwd_copy_thread, &up, 0, NULL);
    HANDLE thd = CreateThread(NULL, 0, fwd_copy_thread, &down, 0, NULL);
    bool has_cancel = cancel_event != NULL;
    bool up_done = false, down_done = false;
    bool first_seen = false;
    int first_result = 0;
    char first_err[512];
    first_err[0] = 0;
    while (!up_done || !down_done) {
        HANDLE waits[3];
        int nw = 0;
        int cancel_idx = -1, up_idx = -1, down_idx = -1;
        if (has_cancel) { cancel_idx = nw; waits[nw++] = cancel_event; }
        if (!up_done) { up_idx = nw; waits[nw++] = up.done_event; }
        if (!down_done) { down_idx = nw; waits[nw++] = down.done_event; }
        DWORD w = WaitForMultipleObjects(nw, waits, FALSE, INFINITE);
        if (w == WAIT_FAILED) break;
        if (cancel_idx >= 0 && (int)w == cancel_idx) {
            /* Go AfterFunc sets deadlines to now; emulate by shutting down both */
            shutdown(client, SD_BOTH);
            shutdown(upstream, SD_BOTH);
            has_cancel = false;
            continue;
        }
        if (up_idx >= 0 && (int)w == up_idx && !up_done) {
            up_done = true;
            if (!first_seen) {
                first_seen = true;
                first_result = up.result;
                snprintf(first_err, sizeof(first_err), "%s", up.errmsg);
                if (first_result != 0) { shutdown(client, SD_BOTH); shutdown(upstream, SD_BOTH); }
            }
        }
        if (down_idx >= 0 && (int)w == down_idx && !down_done) {
            down_done = true;
            if (!first_seen) {
                first_seen = true;
                first_result = down.result;
                snprintf(first_err, sizeof(first_err), "%s", down.errmsg);
                if (first_result != 0) { shutdown(client, SD_BOTH); shutdown(upstream, SD_BOTH); }
            }
        }
    }
    if (thu) { WaitForSingleObject(thu, INFINITE); CloseHandle(thu); }
    if (thd) { WaitForSingleObject(thd, INFINITE); CloseHandle(thd); }
    CloseHandle(up.done_event);
    CloseHandle(down.done_event);
    if (first_result != 0) { set_err(err, errlen, "%s", first_err[0] ? first_err : "relay error"); return -1; }
    if (up.result != 0) { set_err(err, errlen, "%s", up.errmsg); return -1; }
    if (down.result != 0) { set_err(err, errlen, "%s", down.errmsg); return -1; }
    return 0;
}

static void format_byte_slice_fwd(char *out, size_t outlen, const uint8_t *b, size_t n) {
    StrBuf sb; sb_init(&sb);
    sb_putc(&sb, '[');
    for (size_t i = 0; i < n; i++) sb_printf(&sb, "%s%u", i ? " " : "", b[i]);
    sb_putc(&sb, ']');
    char *s = sb_finish(&sb);
    snprintf(out, outlen, "%s", s);
    free(s);
}

SOCKET forward_dial_socks5(HANDLE cancel_event, const char *socks5, const char *host,
                           const AddrPort *target, int timeout_ms, char *err, size_t errlen) {
    AddrPort proxy_ap;
    if (!addrport_parse(socks5, &proxy_ap)) {
        set_err(err, errlen, "dial tcp: address %s: missing port in address", socks5);
        return INVALID_SOCKET;
    }
    int64_t deadline = now_ms() + timeout_ms;
    SOCKET conn = dial_addrport(&proxy_ap, cancel_event, deadline, err, errlen);
    if (conn == INVALID_SOCKET) return INVALID_SOCKET;
    bool succeeded = false;
    do {
        static const uint8_t greeting[3] = {5, 1, 0};
        if (sock_write_full_deadline(conn, greeting, 3, cancel_event, deadline, err, errlen) != 0) break;
        uint8_t reply[2];
        if (sock_read_full_deadline(conn, reply, 2, cancel_event, deadline, err, errlen) != 0) break;
        if (reply[0] != 5 || reply[1] != 0) {
            char bs[32];
            format_byte_slice_fwd(bs, sizeof(bs), reply, 2);
            set_err(err, errlen, "SOCKS5 server must accept NOAUTH, got %s", bs);
            break;
        }
        StrBuf req; sb_init(&req);
        sb_putn(&req, "\x05\x01\x00", 3);
        IpAddr host_ip;
        bool host_is_ip = host && *host && ip_parse(host, &host_ip);
        if (host_is_ip) {
            IpAddr u = ip_unmap(&host_ip);
            sb_putc(&req, u.family == 4 ? 1 : 4);
            sb_putn(&req, u.bytes, u.family == 4 ? 4 : 16);
        } else if (host && *host) {
            size_t hl = strlen(host);
            if (hl > 255) {
                set_err(err, errlen, "目标域名过长");
                sb_free(&req);
                break;
            }
            sb_putc(&req, 3);
            sb_putc(&req, (char)hl);
            sb_puts(&req, host);
        } else {
            IpAddr u = ip_unmap(&target->addr);
            sb_putc(&req, u.family == 4 ? 1 : 4);
            sb_putn(&req, u.bytes, u.family == 4 ? 4 : 16);
        }
        sb_putc(&req, (char)(target->port >> 8));
        sb_putc(&req, (char)(target->port & 0xFF));
        int wrc = sock_write_full_deadline(conn, req.data, req.len, cancel_event, deadline, err, errlen);
        sb_free(&req);
        if (wrc != 0) break;
        uint8_t h[4];
        if (sock_read_full_deadline(conn, h, 4, cancel_event, deadline, err, errlen) != 0) break;
        if (h[0] != 5 || h[1] != 0) {
            char bs[64];
            format_byte_slice_fwd(bs, sizeof(bs), h, 4);
            set_err(err, errlen, "SOCKS5 CONNECT failed, reply %s", bs);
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
        succeeded = true;
    } while (0);
    if (!succeeded) {
        closesocket(conn);
        return INVALID_SOCKET;
    }
    sock_set_timeouts(conn, -1, -1);
    return conn;
}

int forwarder_handle(void *ctx_in, HANDLE cancel_event, SOCKET conn,
                     const AddrPort *target, char *err, size_t errlen) {
    Forwarder *f = (Forwarder *)ctx_in;
    uint8_t *prefix = NULL;
    size_t prefix_len = 0;
    char *host = NULL;
    if (read_and_sniff_cancel(cancel_event, conn, f->timeout_ms,
                              &prefix, &prefix_len, &host, err, errlen) != 0) {
        free(prefix);
        free(host);
        return -1;
    }
    int rc;
    bool matched = domain_matcher_empty(&f->domains) || domain_matches(&f->domains, host);
    if (f->logger && host && *host) {
        char target_text[160];
        addrport_format(target, target_text, sizeof(target_text));
        f->logger(f->logger_ctx, matched ? "proxy domain=%s -> %s" : "direct domain=%s -> %s",
                  host, target_text, NULL, NULL, NULL);
    }
    if (matched) {
        SOCKET upstream = forward_dial_socks5(cancel_event, f->socks5, host, target, f->timeout_ms, err, errlen);
        if (upstream == INVALID_SOCKET) rc = -1;
        else {
            rc = relay_tcp_fwd(cancel_event, conn, upstream, prefix, prefix_len, true, err, errlen);
            closesocket(upstream);
        }
    } else {
        /* Go's dialDirect uses net.Dialer{} without a timeout: only context
         * cancellation bounds it. Keep cancel responsiveness but no deadline. */
        int64_t deadline = 0x7FFFFFFFFFFFFFFFLL;
        SOCKET upstream = dial_addrport(target, cancel_event, deadline, err, errlen);
        if (upstream == INVALID_SOCKET) rc = -1;
        else {
            rc = relay_tcp_fwd(cancel_event, conn, upstream, prefix, prefix_len, true, err, errlen);
            closesocket(upstream);
        }
    }
    free(prefix);
    free(host);
    return rc;
}
