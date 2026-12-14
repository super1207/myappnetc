#include "sniff.h"
#include <string.h>
#include <ctype.h>

static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }

bool looks_like_http(const uint8_t *data, size_t len) {
    size_t line_len = len;
    for (size_t i = 0; i < len; i++)
        if (data[i] == '\n') { line_len = i; break; }
    size_t space = (size_t)-1;
    for (size_t i = 0; i < line_len; i++)
        if (data[i] == ' ') { space = i; break; }
    if (space == (size_t)-1 || space < 3 || space > 12) return false;
    for (size_t i = 0; i < space; i++)
        if (data[i] < 'A' || data[i] > 'Z') return false;
    return true;
}

static int find_sub(const uint8_t *data, size_t len, const char *needle) {
    size_t nl = strlen(needle);
    if (len < nl) return -1;
    for (size_t i = 0; i + nl <= len; i++)
        if (memcmp(data + i, needle, nl) == 0) return (int)i;
    return -1;
}

/* A ClientHello may span several TLS records, including its four-byte header.
 * Both the reader and parser use the same record boundaries. */
static int hello_bytes(const uint8_t *data, size_t len, StrBuf *payload) {
    size_t off = 0, total = 0, need = 4;
    uint8_t header[4];
    while (total < need) {
        if (len - off < 5) return (int)off + 5;
        if (data[off] != 0x16) return 0;
        size_t n = be16(data + off + 3);
        off += 5;
        if (!n) return 0;
        if (len - off < n) return (int)(off + n);
        if (total < 4) {
            memcpy(header + total, data + off, n < 4 - total ? n : 4 - total);
            if (header[0] != 1) return 0;
            if (total + n >= 4) need = 4u + ((size_t)header[1] << 16) + be16(header + 2);
        }
        if (payload) sb_putn(payload, data + off, n);
        total += n;
        off += n;
    }
    return (int)off;
}

int needed_bytes(const uint8_t *data, size_t len, int limit) {
    if (len == 0) return 1;
    if (data[0] == 0x16) {
        int need = hello_bytes(data, len, NULL);
        if (!need) return (int)len;
        return need > limit ? limit : need;
    }
    if (len <= 12) {
        size_t i = 0;
        while (i < len && data[i] >= 'A' && data[i] <= 'Z') i++;
        if (i == len) return (int)len + 1;
    }
    if (looks_like_http(data, len)) {
        if (find_sub(data, len, "\r\n\r\n") >= 0 || find_sub(data, len, "\n\n") >= 0)
            return (int)len;
        if ((int)len >= limit) return limit;
        return (int)len + 1;
    }
    return (int)len;
}

static char *split_host_port(const char *value, bool *ok) {
    *ok = false;
    const char *colon = strrchr(value, ':');
    if (!colon) return NULL;
    for (const char *p = value; p < colon; p++)
        if (*p == ':') return NULL;
    const char *port = colon + 1;
    if (!*port) return NULL;
    long v = 0;
    for (const char *p = port; *p; p++) {
        if (!isdigit((unsigned char)*p)) return NULL;
        v = v * 10 + (*p - '0');
        if (v > 65535) return NULL;
    }
    *ok = true;
    return xstrndup(value, (size_t)(colon - value));
}

char *sanitize_host(const char *value_in) {
    char *value = trim_space(value_in);
    if (!*value) { free(value); return xstrdup(""); }
    if (value[0] == '[') {
        const char *end = strchr(value, ']');
        if (end && end > value) {
            char *r = xstrndup(value + 1, (size_t)(end - (value + 1)));
            free(value);
            value = r;
        }
    } else {
        bool ok;
        char *host = split_host_port(value, &ok);
        if (ok) {
            free(value);
            value = host;
        }
    }
    char *lowered = lower_dup(value);
    free(value);
    char *result = trim_suffix_dup(lowered, ".");
    free(lowered);
    if (!*result || contains_any(result, " \t\r\n/\\")) {
        free(result);
        return xstrdup("");
    }
    return result;
}

/* TLS ClientHello SNI extraction (parseTLSServerName). */
/* Real ECH outer ClientHellos use a cover domain as SNI. Chrome/Firefox also
 * send GREASE ECH (0xfe0d) on nearly every ClientHello, where the outer SNI
 * is still the real target. Only a known cover domain is treated as hiding
 * the target; extension presence alone is not evidence of real ECH. */
static bool is_ech_cover_domain(const char *host) {
    if (!host || !*host) return false;
    return ascii_equal_fold(host, "cloudflare-ech.com") ||
           has_suffix(host, ".cloudflare-ech.com");
}

static char *parse_tls_server_name(const uint8_t *records, size_t len) {
    /* reassemble handshake payload from complete records */
    StrBuf hs; sb_init(&hs);
    int need = hello_bytes(records, len, &hs);
    char *empty = xstrdup("");
    if (!need || (size_t)need > len || hs.len < 4) { sb_free(&hs); return empty; }
    int length = ((uint8_t)hs.data[1] << 16) | ((uint8_t)hs.data[2] << 8) | (uint8_t)hs.data[3];
    if (length > (int)hs.len - 4) length = (int)hs.len - 4;
    const uint8_t *body = (const uint8_t *)hs.data + 4;
    int blen = length;
    char *result = empty;
    if (blen < 2 + 32 + 1) { sb_free(&hs); return result; }
    int pos = 2 + 32;
    int session_length = body[pos];
    pos++;
    if (blen < pos + session_length + 2) { sb_free(&hs); return result; }
    pos += session_length;
    int cipher_length = be16(body + pos);
    pos += 2;
    if (blen < pos + cipher_length + 1) { sb_free(&hs); return result; }
    pos += cipher_length;
    int compression_length = body[pos];
    pos++;
    if (blen < pos + compression_length + 2) { sb_free(&hs); return result; }
    pos += compression_length;
    int extensions_length = be16(body + pos);
    pos += 2;
    if (extensions_length > blen - pos) extensions_length = blen - pos;
    int endpos = pos + extensions_length;
    /* Scan the whole extension list for encrypted_client_hello (0xfe0d);
     * extension order is not guaranteed, so this must complete before the
     * SNI extension is trusted or rejected. */
    bool ech_present = false;
    for (int p = pos; p + 4 <= endpos;) {
        int ext_type = be16(body + p);
        int size = be16(body + p + 2);
        p += 4;
        if (p + size > endpos) { sb_free(&hs); return empty; }
        if (ext_type == 0xfe0d) ech_present = true;
        p += size;
    }
    while (pos + 4 <= endpos) {
        int ext_type = be16(body + pos);
        int size = be16(body + pos + 2);
        pos += 4;
        if (pos + size > endpos) { sb_free(&hs); return empty; }
        if (ext_type == 0) {
            const uint8_t *ext = body + pos;
            if (size < 2) { sb_free(&hs); return empty; }
            int list_length = be16(ext);
            if (list_length > size - 2) list_length = size - 2;
            const uint8_t *entry = ext + 2;
            if (list_length >= 3 && entry[0] == 0) {
                int name_length = be16(entry + 1);
                if (3 + name_length <= list_length) {
                    char *name = xstrndup((const char *)entry + 3, (size_t)name_length);
                    char *clean = sanitize_host(name);
                    free(name);
                    sb_free(&hs);
                    if (ech_present && is_ech_cover_domain(clean)) {
                        free(clean);
                        return empty;
                    }
                    free(empty);
                    return clean;
                }
            }
            sb_free(&hs);
            return empty;
        }
        pos += size;
    }
    sb_free(&hs);
    return result;
}

static char *parse_http_host(const uint8_t *data, size_t len) {
    int header_end = find_sub(data, len, "\r\n\r\n");
    if (header_end < 0) header_end = find_sub(data, len, "\n\n");
    size_t hlen = header_end >= 0 ? (size_t)header_end : len;
    char *text = xstrndup((const char *)data, hlen);
    /* normalize CRLF -> LF, split lines */
    StrBuf norm; sb_init(&norm);
    for (size_t i = 0; i < hlen; i++) {
        if (text[i] == '\r' && text[i + 1] == '\n') { sb_putc(&norm, '\n'); i++; }
        else sb_putc(&norm, text[i]);
    }
    free(text);
    char *joined = sb_finish(&norm);
    char *result = xstrdup("");
    /* first line */
    char *first_nl = strchr(joined, '\n');
    size_t first_len = first_nl ? (size_t)(first_nl - joined) : strlen(joined);
    char *copy = xstrndup(joined, first_len);
    char *sp1 = strchr(copy, ' ');
    if (sp1) {
        *sp1 = 0;
        char *rest = sp1 + 1;
        char *sp2 = strchr(rest, ' ');
        if (sp2) *sp2 = 0;
        if (*rest) {
            if (ascii_equal_fold(copy, "CONNECT")) {
                free(result);
                result = sanitize_host(rest);
                free(copy);
                free(joined);
                return result;
            }
        }
    }
    free(copy);
    /* Host headers: scan lines after the first */
    {
        char *p = strchr(joined, '\n');
        if (p) {
            p++;
            while (*p) {
                char *nl = strchr(p, '\n');
                size_t llen = nl ? (size_t)(nl - p) : strlen(p);
                char *l = xstrndup(p, llen);
                char *colon = strchr(l, ':');
                if (colon) {
                    *colon = 0;
                    char *name = trim_space(l);
                    if (ascii_equal_fold(name, "host")) {
                        free(result);
                        result = sanitize_host(colon + 1);
                        free(name);
                        free(l);
                        free(joined);
                        return result;
                    }
                    free(name);
                }
                free(l);
                if (!nl) break;
                p = nl + 1;
            }
        }
    }
    free(joined);
    return result;
}

char *sniff_host(const uint8_t *data, size_t len) {
    if (len == 0) return xstrdup("");
    if (data[0] == 0x16) return parse_tls_server_name(data, len);
    if (looks_like_http(data, len)) return parse_http_host(data, len);
    return xstrdup("");
}
