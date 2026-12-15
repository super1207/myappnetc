#include "divert_socks.h"
#include <string.h>
#include <stdio.h>

void divert_reset_tcp(SOCKET s) { reset_tcp(s); }

static void format_byte_slice(char *out, size_t outlen, const uint8_t *b, size_t n) {
    StrBuf sb; sb_init(&sb);
    sb_putc(&sb, '[');
    for (size_t i = 0; i < n; i++) sb_printf(&sb, "%s%u", i ? " " : "", b[i]);
    sb_putc(&sb, ']');
    char *s = sb_finish(&sb);
    snprintf(out, outlen, "%s", s);
    free(s);
}

static SOCKET request(AddrPort *bound, HANDLE cancel_event, const char *socks5,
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
            format_byte_slice(bs, sizeof(bs), reply, 2);
            set_err(err, errlen, "SOCKS5 server must accept NOAUTH, got %s", bs);
            break;
        }
        StrBuf req; sb_init(&req);
        sb_putn(&req, bound ? "\x05\x03\x00" : "\x05\x01\x00", 3);
        IpAddr u = ip_unmap(&target->addr);
        sb_putc(&req, u.family == 4 ? 1 : 4);
        sb_putn(&req, u.bytes, u.family == 4 ? 4 : 16);
        sb_putc(&req, (char)(target->port >> 8));
        sb_putc(&req, (char)(target->port & 0xFF));
        int wrc = sock_write_full_deadline(conn, req.data, req.len, cancel_event, deadline, err, errlen);
        sb_free(&req);
        if (wrc != 0) break;
        uint8_t h[4];
        if (sock_read_full_deadline(conn, h, 4, cancel_event, deadline, err, errlen) != 0) break;
        if (h[0] != 5 || h[1] != 0 || h[2] != 0) {
            char bs[64];
            format_byte_slice(bs, sizeof(bs), h, 4);
            set_err(err, errlen, "SOCKS5 %s failed, reply %s", bound ? "UDP ASSOCIATE" : "CONNECT", bs);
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
            if (bound) {
                if (h[3] == 3) {
                    set_err(err, errlen, "UDP relay requires a numeric address");
                    break;
                }
                bound->addr = n == 4 ? ip_from_v4(discard) : ip_from_v6(discard);
                if (ip_is_unspecified(&bound->addr)) bound->addr = proxy_ap.addr;
                bound->port = (uint16_t)((discard[n] << 8) | discard[n + 1]);
                if (!ip_is_loopback(&bound->addr) || !bound->port) {
                    set_err(err, errlen, "invalid local UDP relay address");
                    break;
                }
            }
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

SOCKET divert_dial_socks(HANDLE cancel, const char *proxy, const AddrPort *target,
                         int timeout_ms, char *err, size_t errlen) {
    return request(NULL, cancel, proxy, target, timeout_ms, err, errlen);
}

SOCKET divert_associate(HANDLE cancel, const char *proxy, AddrPort *relay, char *err, size_t len) {
    AddrPort any = {0};
    any.addr.family = 4;
    return request(relay, cancel, proxy, &any, 3000, err, len);
}
