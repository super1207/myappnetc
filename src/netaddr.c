#include "netaddr.h"
#include <string.h>
#include <ctype.h>
#include <stdio.h>

static bool parse_ipv4(const char *s, const char **end_out, uint8_t out[4]) {
    const char *p = s;
    for (int part = 0; part < 4; part++) {
        if (!isdigit((unsigned char)*p)) return false;
        /* leading zero: "0" alone ok, "01" invalid (Go netip) */
        if (p[0] == '0' && isdigit((unsigned char)p[1])) return false;
        int v = 0;
        int digits = 0;
        while (isdigit((unsigned char)*p)) {
            v = v * 10 + (*p - '0');
            if (v > 255) return false;
            digits++;
            if (digits > 3) return false;
            p++;
        }
        if (digits == 0) return false;
        out[part] = (uint8_t)v;
        if (part < 3) {
            if (*p != '.') return false;
            p++;
        }
    }
    if (end_out) *end_out = p;
    return true;
}

bool ip_parse_v4_strict(const char *s, uint8_t out[4]) {
    const char *end = NULL;
    if (!parse_ipv4(s, &end, out)) return false;
    return *end == 0;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* Parse IPv6 per Go netip.ParseAddr (zones separated by caller for the
 * address part; here s has no '%'). Supports embedded IPv4 tail. */
static bool parse_ipv6(const char *s, uint8_t out[16]) {
    uint16_t groups[8];
    int ngroups = 0;
    const char *p = s;
    if (*p == 0) return false;
    /* leading "::" special case handled in loop via empty first field */
    bool compression_used = false;
    int compress_at = -1;
    /* empty string / single ':' rejected naturally below */
    while (*p) {
        if (*p == ':') {
            if (p == s) {
                /* must be "::" */
                if (p[1] != ':') return false;
                if (compression_used) return false;
                compression_used = true;
                compress_at = ngroups;
                p += 2;
                if (*p == 0) break;
                continue;
            }
            /* separator: previous group already consumed */
            p++;
            if (*p == ':') {
                if (compression_used) return false;
                compression_used = true;
                compress_at = ngroups;
                p++;
                if (*p == 0) break;
                continue;
            }
            if (*p == 0) return false; /* trailing single ':' */
            /* else fall through to parse a group at p */
        }
        if (ngroups >= 8) return false;
        /* embedded IPv4? look for '.' ahead in this field */
        const char *field_end = p;
        while (*field_end && *field_end != ':') field_end++;
        bool has_dot = false;
        for (const char *q = p; q < field_end; q++) if (*q == '.') has_dot = true;
        if (has_dot) {
            uint8_t v4[4];
            const char *end = NULL;
            if (!parse_ipv4(p, &end, v4)) return false;
            if (end != field_end) return false;
            if (ngroups > 6) return false;
            groups[ngroups++] = (uint16_t)((v4[0] << 8) | v4[1]);
            groups[ngroups++] = (uint16_t)((v4[2] << 8) | v4[3]);
            p = field_end;
            break;
        }
        int v = 0;
        int digits = 0;
        while (*p && *p != ':') {
            int h = hexval(*p);
            if (h < 0) return false;
            v = (v << 4) | h;
            digits++;
            if (digits > 4) return false;
            p++;
        }
        if (digits == 0) return false;
        groups[ngroups++] = (uint16_t)v;
        if (*p == 0) break;
        /* next char is ':'; loop handles separator or "::" */
        if (p[1] == 0 && p[0] == ':') return false; /* trailing ':' */
    }
    if (compress_at < 0) compress_at = ngroups;
    if (compression_used) {
        if (ngroups >= 8) return false; /* "::" must compress at least one group... Go: allows "::" replacing zero groups? e.g. "1:2:3:4:5:6:7::" invalid (too many). ngroups==8 with compression: Go parseAddr allows? It requires ellipsis to stand for at least one group? netip: rejects if n>=8 at ellipsis? Keep: allow only ngroups<8 */
        int missing = 8 - ngroups;
        /* shift tail groups right */
        memmove(groups + compress_at + missing, groups + compress_at,
                (size_t)(ngroups - compress_at) * sizeof(uint16_t));
        memset(groups + compress_at, 0, (size_t)missing * sizeof(uint16_t));
    } else {
        if (ngroups != 8) return false;
    }
    for (int i = 0; i < 8; i++) {
        out[2 * i] = (uint8_t)(groups[i] >> 8);
        out[2 * i + 1] = (uint8_t)(groups[i] & 0xFF);
    }
    return true;
}

bool ip_parse(const char *s, IpAddr *out) {
    memset(out, 0, sizeof(*out));
    if (!s || !*s) return false;
    /* zone: split at first '%' (Go allows zone on IPv6; IPv4 with % is invalid) */
    const char *pct = strchr(s, '%');
    char addrbuf[128];
    const char *zone = "";
    if (pct) {
        size_t alen = (size_t)(pct - s);
        if (alen >= sizeof(addrbuf)) return false;
        memcpy(addrbuf, s, alen);
        addrbuf[alen] = 0;
        zone = pct + 1;
        if (!*zone) return false;
        if (strlen(zone) >= sizeof(out->zone)) return false;
        /* Go: zone may not contain '%' (already first) - fine */
        s = addrbuf;
    }
    if (strchr(s, ':')) {
        uint8_t b[16];
        if (!parse_ipv6(s, b)) return false;
        out->family = 6;
        memcpy(out->bytes, b, 16);
        strncpy(out->zone, zone, sizeof(out->zone) - 1);
        return true;
    }
    /* no colon: IPv4, zone not allowed */
    if (pct) return false;
    uint8_t b[4];
    if (!ip_parse_v4_strict(s, b)) return false;
    out->family = 4;
    memcpy(out->bytes, b, 4);
    return true;
}

bool ip_is_valid(const IpAddr *a) { return a && (a->family == 4 || a->family == 6); }
bool ip_is4(const IpAddr *a) { return a->family == 4; }
bool ip_is6(const IpAddr *a) { return a->family == 6; }
bool ip_is4in6(const IpAddr *a) {
    if (a->family != 6) return false;
    for (int i = 0; i < 10; i++) if (a->bytes[i] != 0) return false;
    return a->bytes[10] == 0xFF && a->bytes[11] == 0xFF;
}
IpAddr ip_unmap(const IpAddr *a) {
    if (!ip_is4in6(a)) return *a;
    IpAddr r;
    memset(&r, 0, sizeof(r));
    r.family = 4;
    memcpy(r.bytes, a->bytes + 12, 4);
    return r;
}
int ip_bitlen(const IpAddr *a) { return a->family == 4 ? 32 : (a->family == 6 ? 128 : 0); }

bool ip_is_unspecified(const IpAddr *a) {
    if (a->family == 4) return a->bytes[0] == 0 && a->bytes[1] == 0 && a->bytes[2] == 0 && a->bytes[3] == 0;
    if (a->family == 6) {
        for (int i = 0; i < 16; i++) if (a->bytes[i]) return false;
        return true;
    }
    return false;
}
bool ip_is_loopback(const IpAddr *a) {
    IpAddr u = ip_unmap(a);
    if (u.family == 4) return u.bytes[0] == 127;
    if (u.family == 6) {
        for (int i = 0; i < 15; i++) if (u.bytes[i]) return false;
        return u.bytes[15] == 1;
    }
    return false;
}
bool ip_is_link_local_unicast(const IpAddr *a) {
    IpAddr u = ip_unmap(a);
    if (u.family == 4) return u.bytes[0] == 169 && u.bytes[1] == 254;
    if (u.family == 6) return (u.bytes[0] == 0xFE) && ((u.bytes[1] & 0xC0) == 0x80);
    return false;
}
bool ip_is_multicast(const IpAddr *a) {
    IpAddr u = ip_unmap(a);
    if (u.family == 4) return (u.bytes[0] & 0xF0) == 0xE0;
    if (u.family == 6) return u.bytes[0] == 0xFF;
    return false;
}
bool ip_is_global_unicast(const IpAddr *a) {
    if (!ip_is_valid(a)) return false;
    IpAddr u = ip_unmap(a);
    if (u.family == 4 && (ip_is_unspecified(&u) ||
        (u.bytes[0] == 255 && u.bytes[1] == 255 && u.bytes[2] == 255 && u.bytes[3] == 255)))
        return false;
    return !ip_is_unspecified(&u) && !ip_is_loopback(&u) && !ip_is_multicast(&u) &&
           !ip_is_link_local_unicast(&u);
}

bool ip_equal(const IpAddr *a, const IpAddr *b) {
    if (a->family != b->family) return false;
    int n = a->family == 4 ? 4 : 16;
    return memcmp(a->bytes, b->bytes, (size_t)n) == 0 && strcmp(a->zone, b->zone) == 0;
}
bool addrport_equal(const AddrPort *a, const AddrPort *b) {
    return a->port == b->port && ip_equal(&a->addr, &b->addr);
}

bool prefix_parse(const char *s, IpPrefix *out) {
    memset(out, 0, sizeof(*out));
    out->bits = -1;
    const char *slash = strrchr(s, '/');
    if (!slash) return false;
    char addrbuf[128];
    size_t alen = (size_t)(slash - s);
    if (alen == 0 || alen >= sizeof(addrbuf)) return false;
    memcpy(addrbuf, s, alen);
    addrbuf[alen] = 0;
    IpAddr a;
    if (!ip_parse(addrbuf, &a)) return false;
    const char *bits_s = slash + 1;
    if (!*bits_s) return false;
    /* Go netip: no leading zeros except "0" itself, digits only */
    if (bits_s[0] == '0' && bits_s[1] != 0) return false;
    int bits = 0;
    for (const char *p = bits_s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return false;
        bits = bits * 10 + (*p - '0');
        if (bits > 1000) return false;
    }
    if (bits < 0 || bits > ip_bitlen(&a)) return false;
    out->addr = a;
    out->bits = bits;
    out->valid = true;
    ip_prefix_masked(out);
    return true;
}
void ip_prefix_masked(IpPrefix *p) {
    int nbytes = p->addr.family == 4 ? 4 : 16;
    for (int i = 0; i < nbytes; i++) {
        int bitpos = i * 8;
        if (bitpos >= p->bits) p->addr.bytes[i] = 0;
        else if (bitpos + 8 > p->bits) {
            int keep = p->bits - bitpos; /* 1..7 */
            p->addr.bytes[i] &= (uint8_t)(0xFF << (8 - keep));
        }
    }
}
bool prefix_contains(const IpPrefix *p, const IpAddr *a) {
    if (!p->valid) return false;
    if (p->addr.family != a->family) return false; /* Go: 4in6 not unmapped here */
    int nbytes = p->addr.family == 4 ? 4 : 16;
    for (int i = 0; i < nbytes; i++) {
        int bitpos = i * 8;
        uint8_t mask;
        if (bitpos >= p->bits) break;
        if (bitpos + 8 > p->bits) mask = (uint8_t)(0xFF << (8 - (p->bits - bitpos)));
        else mask = 0xFF;
        if ((p->addr.bytes[i] & mask) != (a->bytes[i] & mask)) return false;
    }
    return true;
}

/* Go netip Addr.String for IPv6: longest zero run (len>=2, first wins) as "::". */
static void format_v6(const IpAddr *a, char *out, size_t outlen) {
    uint16_t w[8];
    for (int i = 0; i < 8; i++) w[i] = (uint16_t)((a->bytes[2 * i] << 8) | a->bytes[2 * i + 1]);
    int best_start = -1, best_len = 0;
    int i = 0;
    while (i < 8) {
        if (w[i] == 0) {
            int j = i;
            while (j < 8 && w[j] == 0) j++;
            int run = j - i;
            if (run > best_len) { best_len = run; best_start = i; }
            i = j;
        } else i++;
    }
    if (best_len < 2) { best_start = -1; best_len = 0; }
    /* 4in6 dotted form */
    bool v4tail = false;
    if (ip_is4in6(a)) {
        /* Go prints ::ffff:a.b.c.d ; the zero run is words 0..4 (len 5) plus word5=0xffff */
        v4tail = true;
        best_start = 0; best_len = 5;
    }
    StrBuf b; sb_init(&b);
    int idx = 0;
    bool need_colon = false;
    while (idx < 8) {
        if (idx == best_start) {
            sb_puts(&b, "::");
            idx += best_len;
            need_colon = false;
            if (idx >= 8) break;
            continue;
        }
        if (need_colon) sb_putc(&b, ':');
        if (v4tail && idx == 6) {
            sb_printf(&b, "%u.%u.%u.%u", a->bytes[12], a->bytes[13], a->bytes[14], a->bytes[15]);
            idx = 8;
            break;
        }
        sb_printf(&b, "%x", w[idx]);
        idx++;
        need_colon = true;
    }
    if (b.len == 0) sb_puts(&b, "::");
    /* edge: address ending exactly at compression e.g. "::" handled; "1::" loop ends with idx=8 after "::" appended */
    char *tmp = sb_finish(&b);
    snprintf(out, outlen, "%s", tmp);
    free(tmp);
}

void ip_format(const IpAddr *a, char *out, size_t outlen) {
    if (!ip_is_valid(a)) { snprintf(out, outlen, "invalid IP"); return; }
    if (a->family == 4) {
        snprintf(out, outlen, "%u.%u.%u.%u", a->bytes[0], a->bytes[1], a->bytes[2], a->bytes[3]);
        return;
    }
    char buf[96];
    format_v6(a, buf, sizeof(buf));
    if (a->zone[0]) snprintf(out, outlen, "%s%%%s", buf, a->zone);
    else snprintf(out, outlen, "%s", buf);
}

IpAddr ip_from_v4(const uint8_t b[4]) {
    IpAddr a; memset(&a, 0, sizeof(a));
    a.family = 4; memcpy(a.bytes, b, 4);
    return a;
}
IpAddr ip_from_v6(const uint8_t b[16]) {
    IpAddr a; memset(&a, 0, sizeof(a));
    a.family = 6; memcpy(a.bytes, b, 16);
    return a;
}
AddrPort addrport_make(IpAddr a, uint16_t port) {
    AddrPort ap; ap.addr = a; ap.port = port; return ap;
}

bool addrport_parse(const char *s, AddrPort *out) {
    memset(out, 0, sizeof(*out));
    if (!s || !*s) return false;
    const char *port_s = NULL;
    char addrbuf[160];
    if (s[0] == '[') {
        const char *close = strchr(s, ']');
        if (!close || close[1] != ':') return false;
        size_t alen = (size_t)(close - (s + 1));
        if (alen == 0 || alen >= sizeof(addrbuf)) return false;
        memcpy(addrbuf, s + 1, alen);
        addrbuf[alen] = 0;
        port_s = close + 2;
        /* Go: bracketed form must be IPv6 (ParseAddr accepts IPv4 in brackets too? netip ParseAddrPort: splits at ']', then ParseAddr; IPv4 in brackets is accepted by ParseAddrPort? Go docs: ParseAddrPort accepts "[1.2.3.4]:80"? I believe yes it parses addr inside brackets generally. Keep general.) */
        IpAddr a;
        if (!ip_parse(addrbuf, &a)) return false;
        out->addr = a;
    } else {
        const char *colon = strrchr(s, ':');
        if (!colon) return false;
        size_t alen = (size_t)(colon - s);
        if (alen == 0 || alen >= sizeof(addrbuf)) return false;
        memcpy(addrbuf, s, alen);
        addrbuf[alen] = 0;
        /* unbracketed IPv6 without port separator ambiguity: ParseAddr requires v6 bracketed in AddrPort; if addrbuf contains ':' ParseAddr succeeds but Go ParseAddrPort rejects unbracketed v6 (it takes last colon as port sep leaving v6 partial which fails ParseAddr unless valid v6 with port... e.g. "::1:80" -> addr "::1" port 80?? Go SplitAddrPort: unbracketed with multiple colons is error "too many colons". Enforce: */
        if (strchr(addrbuf, ':')) return false;
        port_s = colon + 1;
        IpAddr a;
        if (!ip_parse(addrbuf, &a)) return false;
        out->addr = a;
    }
    if (!*port_s) return false;
    long port = 0;
    for (const char *p = port_s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return false;
        port = port * 10 + (*p - '0');
        if (port > 65535) return false;
    }
    out->port = (uint16_t)port;
    return true;
}

void addrport_format(const AddrPort *ap, char *out, size_t outlen) {
    char abuf[144];
    ip_format(&ap->addr, abuf, sizeof(abuf));
    if (ap->addr.family == 6)
        snprintf(out, outlen, "[%s]:%u", abuf, ap->port);
    else
        snprintf(out, outlen, "%s:%u", abuf, ap->port);
}

uint32_t tuple_hash(const AddrPort *local, const AddrPort *remote) {
    uint32_t h = 2166136261u;
    const uint8_t *parts[2] = { local->addr.bytes, remote->addr.bytes };
    int lens[2] = { local->addr.family == 4 ? 4 : 16, remote->addr.family == 4 ? 4 : 16 };
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < lens[k]; i++) { h ^= parts[k][i]; h *= 16777619u; }
        h ^= (uint32_t)lens[k]; h *= 16777619u;
    }
    h ^= local->port; h *= 16777619u;
    h ^= remote->port + 0x9e3779b9u; h *= 16777619u;
    return h;
}
