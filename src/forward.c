#include "forward.h"
#include "sniff.h"
#include "divert_socks.h"
#include <string.h>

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
    f->allow_unknown_direct = false;
    f->debug_mode = NULL;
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

/* Bound the first-byte wait independently of fragmented request parsing. */
static int read_prefix(HANDLE cancel_event, SOCKET conn, int timeout_ms,
                          uint8_t **prefix_out, size_t *len_out,
                          char **host_out, char *err, size_t errlen) {
    *prefix_out = NULL;
    *len_out = 0;
    *host_out = NULL;
    int64_t deadline = now_ms() + 1000;
    StrBuf prefix; sb_init(&prefix);
    uint8_t chunk[2048];
    while (prefix.len < MAX_SNIFF_BYTES) {
        int want = needed_bytes((const uint8_t *)prefix.data, prefix.len, MAX_SNIFF_BYTES);
        if (want > 0 && (int)prefix.len >= want) break;
        int64_t remain = deadline - now_ms();
        if (remain <= 0) break; /* timeout with whatever we have */
        if (cancel_event && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0) {
            sb_free(&prefix);
            set_err(err, errlen, "operation cancelled");
            return -1;
        }
        fd_set reads;
        FD_ZERO(&reads);
        FD_SET(conn, &reads);
        struct timeval slice = {0, (long)(remain > 100 ? 100 : remain) * 1000};
        int ready = select(0, &reads, NULL, NULL, &slice);
        if (!ready) continue;
        size_t room = MAX_SNIFF_BYTES - prefix.len;
        int n = ready == SOCKET_ERROR ? SOCKET_ERROR :
            recv(conn, (char *)chunk, (int)(room < sizeof(chunk) ? room : sizeof(chunk)), 0);
        if (n == SOCKET_ERROR) {
            sock_format_error(err, errlen, WSAGetLastError());
            sb_free(&prefix);
            return -1;
        }
        if (!n) break;
        if (!prefix.len) deadline = now_ms() + timeout_ms;
        sb_putn(&prefix, chunk, (size_t)n);
    }
    *host_out = sniff_host((const uint8_t *)prefix.data, prefix.len);
    *len_out = prefix.len;
    *prefix_out = (uint8_t *)sb_finish(&prefix);
    return 0;
}

int forwarder_handle(void *ctx, HANDLE cancel, SOCKET conn, const AddrPort *target,
                     DivertStream *stream, char *err, size_t errlen) {
    Forwarder *f = ctx;
    bool filtered = !domain_matcher_empty(&f->domains);
    if (!filtered && !(f->debug_mode && InterlockedCompareExchange(f->debug_mode, 0, 0))) {
        stream->proxied = true;
        stream->upstream = divert_dial_socks(cancel, f->socks5, target, f->timeout_ms, err, errlen);
        return stream->upstream == INVALID_SOCKET ? -1 : 0;
    }
    /* Optional debug inspection has a shorter deadline than rule matching. */
    if (read_prefix(cancel, conn, filtered ? f->timeout_ms : 500, &stream->prefix,
                    &stream->len, &stream->host, err, errlen)) return -1;
    const char *host = stream->host;
    if (filtered && !*host && !f->allow_unknown_direct) {
        set_err(err, errlen, "无法识别目标域名，已阻止连接");
        return -1;
    }
    bool matched = !filtered || domain_matches(&f->domains, host);
    if (f->logger && (filtered || *host)) {
        char address[160];
        addrport_format(target, address, sizeof(address));
        char *line = xasprintf("[%s] %s：%s → %s", stream->app, matched ? "代理" : *host ? "规则直连" : "异常直连",
                               *host ? host : "未知域名", address);
        f->logger(f->logger_ctx, line);
        free(line);
    }
    stream->proxied = matched;
    stream->upstream = matched ?
        divert_dial_socks_host(cancel, f->socks5, host, target, f->timeout_ms, err, errlen) :
        dial_addrport(target, cancel, now_ms() + f->timeout_ms, err, errlen);
    return stream->upstream == INVALID_SOCKET ? -1 : 0;
}
