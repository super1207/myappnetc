#include "util.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include <ctype.h>

void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) { fputs("out of memory\n", stderr); exit(1); }
    return p;
}
void *xcalloc(size_t count, size_t size) {
    void *p = calloc(count ? count : 1, size ? size : 1);
    if (!p) { fputs("out of memory\n", stderr); exit(1); }
    return p;
}
void *xrealloc(void *p, size_t n) {
    void *q = realloc(p, n ? n : 1);
    if (!q) { fputs("out of memory\n", stderr); exit(1); }
    return q;
}
char *xstrdup(const char *s) {
    if (!s) s = "";
    size_t n = strlen(s) + 1;
    char *p = xmalloc(n);
    memcpy(p, s, n);
    return p;
}
char *xstrndup(const char *s, size_t n) {
    char *p = xmalloc(n + 1);
    memcpy(p, s, n);
    p[n] = 0;
    return p;
}
char *xasprintf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return xstrdup(""); }
    char *buf = xmalloc((size_t)need + 1);
    vsnprintf(buf, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    return buf;
}

void sb_init(StrBuf *b) { b->data = NULL; b->len = 0; b->cap = 0; }
void sb_free(StrBuf *b) { free(b->data); b->data = NULL; b->len = b->cap = 0; }
static void sb_reserve(StrBuf *b, size_t extra) {
    if (b->len + extra + 1 > b->cap) {
        size_t nc = b->cap ? b->cap * 2 : 128;
        while (nc < b->len + extra + 1) nc *= 2;
        b->data = xrealloc(b->data, nc);
        b->cap = nc;
    }
}
void sb_putn(StrBuf *b, const void *p, size_t n) {
    sb_reserve(b, n);
    memcpy(b->data + b->len, p, n);
    b->len += n;
    b->data[b->len] = 0;
}
void sb_puts(StrBuf *b, const char *s) { sb_putn(b, s, strlen(s)); }
void sb_putc(StrBuf *b, char c) { sb_putn(b, &c, 1); }
void sb_printf(StrBuf *b, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    va_list ap2; va_copy(ap2, ap);
    int need = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (need < 0) { va_end(ap2); return; }
    sb_reserve(b, (size_t)need);
    vsnprintf(b->data + b->len, (size_t)need + 1, fmt, ap2);
    va_end(ap2);
    b->len += (size_t)need;
}
char *sb_finish(StrBuf *b) {
    if (!b->data) return xstrdup("");
    char *r = b->data;
    b->data = NULL; b->len = b->cap = 0;
    return r;
}

void sl_init(StrList *l) { l->items = NULL; l->len = 0; l->cap = 0; }
void sl_free(StrList *l) {
    for (size_t i = 0; i < l->len; i++) free(l->items[i]);
    free(l->items);
    sl_init(l);
}
void sl_push_owned(StrList *l, char *s) {
    if (l->len == l->cap) {
        l->cap = l->cap ? l->cap * 2 : 8;
        l->items = xrealloc(l->items, l->cap * sizeof(char *));
    }
    l->items[l->len++] = s;
}
void sl_push(StrList *l, const char *s) { sl_push_owned(l, xstrdup(s)); }
void sl_copy_into(StrList *dst, const StrList *src) {
    sl_init(dst);
    for (size_t i = 0; i < src->len; i++) sl_push(dst, src->items[i]);
}
char *sl_join(const StrList *l, const char *sep) {
    StrBuf b; sb_init(&b);
    for (size_t i = 0; i < l->len; i++) {
        if (i) sb_puts(&b, sep);
        sb_puts(&b, l->items[i]);
    }
    return sb_finish(&b);
}

/* ---- UTF-8 ---- */
int utf8_decode(const char *s, uint32_t *cp) {
    unsigned char c = (unsigned char)s[0];
    if (c == 0) { *cp = 0; return 0; }
    if (c < 0x80) { *cp = c; return 1; }
    if ((c & 0xE0) == 0xC0 && (s[1] & 0xC0) == 0x80) {
        uint32_t v = ((uint32_t)(c & 0x1F) << 6) | (uint32_t)(s[1] & 0x3F);
        if (v < 0x80) goto invalid;
        *cp = v; return 2;
    }
    if ((c & 0xF0) == 0xE0 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80) {
        uint32_t v = ((uint32_t)(c & 0x0F) << 12) | ((uint32_t)(s[1] & 0x3F) << 6) | (uint32_t)(s[2] & 0x3F);
        if (v < 0x800 || (v >= 0xD800 && v <= 0xDFFF)) goto invalid;
        *cp = v; return 3;
    }
    if ((c & 0xF8) == 0xF0 && (s[1] & 0xC0) == 0x80 && (s[2] & 0xC0) == 0x80 && (s[3] & 0xC0) == 0x80) {
        uint32_t v = ((uint32_t)(c & 0x07) << 18) | ((uint32_t)(s[1] & 0x3F) << 12) | ((uint32_t)(s[2] & 0x3F) << 6) | (uint32_t)(s[3] & 0x3F);
        if (v < 0x10000 || v > 0x10FFFF) goto invalid;
        *cp = v; return 4;
    }
invalid:
    *cp = 0xFFFD;
    return 1;
}
int utf8_encode(uint32_t cp, char out[4]) {
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}
bool utf8_valid(const char *s) {
    while (*s) {
        uint32_t cp;
        unsigned char lead = (unsigned char)*s;
        int n = utf8_decode(s, &cp);
        if (cp == 0xFFFD && lead >= 0x80) {
            /* a legitimately encoded U+FFFD is 3 bytes and decodes to >=2 */
            if (n < 2) return false;
        }
        s += n;
    }
    return true;
}

WCHAR *utf8_to_wide(const char *s) {
    int need = MultiByteToWideChar(CP_UTF8, 0, s, -1, NULL, 0);
    if (need <= 0) { WCHAR *e = xmalloc(sizeof(WCHAR)); e[0] = 0; return e; }
    WCHAR *w = xmalloc((size_t)need * sizeof(WCHAR));
    MultiByteToWideChar(CP_UTF8, 0, s, -1, w, need);
    return w;
}
char *wide_to_utf8(const WCHAR *w) {
    int need = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    if (need <= 0) return xstrdup("");
    char *s = xmalloc((size_t)need);
    WideCharToMultiByte(CP_UTF8, 0, w, -1, s, need, NULL, NULL);
    return s;
}

bool unicode_is_space(uint32_t cp) {
    if (cp == ' ' || cp == '\t' || cp == '\n' || cp == '\v' || cp == '\f' || cp == '\r') return true;
    if (cp == 0x85 || cp == 0xA0 || cp == 0x1680 || cp == 0x2028 || cp == 0x2029 ||
        cp == 0x202F || cp == 0x205F || cp == 0x3000 || cp == 0xFEFF) return true;
    if (cp >= 0x2000 && cp <= 0x200A) return true;
    return false;
}

char *trim_space(const char *s) {
    if (!s) return xstrdup("");
    const char *p = s;
    while (*p) {
        uint32_t cp;
        int n = utf8_decode(p, &cp);
        if (!unicode_is_space(cp)) break;
        p += n;
    }
    const char *end = s + strlen(s);
    while (end > p) {
        /* walk back one codepoint: find start by scanning from p */
        const char *q = p;
        const char *prev = p;
        uint32_t cp = 0;
        while (q < end) {
            prev = q;
            int n = utf8_decode(q, &cp);
            if (n <= 0) break;
            q += n;
        }
        if (q != end || !unicode_is_space(cp)) break;
        end = prev;
    }
    return xstrndup(p, (size_t)(end - p));
}

/* Simple (1:1) lowercase mapping sufficient for Go TrimSpace/ToLower uses
 * in this program: ASCII, Latin-1, Greek, Cyrillic and a few compatibility
 * letters that Go's SimpleFold also folds (Kelvin sign, Angstrom sign). */
static uint32_t unicode_lower1(uint32_t cp) {
    if (cp >= 'A' && cp <= 'Z') return cp + 32;
    if (cp >= 0xC0 && cp <= 0xDE && cp != 0xD7) return cp + 32;      /* Latin-1 */
    if (cp >= 0x391 && cp <= 0x3AB) {                                  /* Greek */
        if (cp == 0x3A3) return 0x3C3;
        return cp + 32;
    }
    if (cp >= 0x410 && cp <= 0x42F) return cp + 32;                    /* Cyrillic */
    if (cp == 0x401) return 0x451;
    if (cp == 0x212A) return 'k';                                      /* Kelvin */
    if (cp == 0x212B) return 0xE5;                                     /* Angstrom */
    return cp;
}

uint32_t unicode_simple_fold(uint32_t cp) {
    uint32_t lo = unicode_lower1(cp);
    if (cp == 0x3C2) return 0x3C3;    /* final sigma folds with sigma */
    if (cp == 0x17F) return 's';      /* long s */
    return lo;
}

char *lower_dup(const char *s) {
    StrBuf b; sb_init(&b);
    const char *p = s;
    while (*p) {
        uint32_t cp;
        int n = utf8_decode(p, &cp);
        uint32_t lo = unicode_lower1(cp);
        char enc[4];
        int m = utf8_encode(lo, enc);
        sb_putn(&b, enc, (size_t)m);
        p += n;
    }
    return sb_finish(&b);
}

void lower_inplace_utf8(char *s) {
    char *d = lower_dup(s);
    strcpy(s, d);
    free(d);
}

bool equal_fold(const char *a, const char *b) {
    const char *pa = a, *pb = b;
    for (;;) {
        uint32_t ca, cb;
        int na = utf8_decode(pa, &ca);
        int nb = utf8_decode(pb, &cb);
        if (ca == 0 || cb == 0) return ca == cb;
        if (unicode_simple_fold(ca) != unicode_simple_fold(cb)) return false;
        pa += na; pb += nb;
    }
}

bool has_prefix(const char *s, const char *prefix) {
    size_t n = strlen(prefix);
    return strlen(s) >= n && memcmp(s, prefix, n) == 0;
}
bool has_suffix(const char *s, const char *suffix) {
    size_t ls = strlen(s), lf = strlen(suffix);
    return ls >= lf && memcmp(s + ls - lf, suffix, lf) == 0;
}
char *trim_suffix_dup(const char *s, const char *suffix) {
    size_t ls = strlen(s), lf = strlen(suffix);
    if (ls >= lf && memcmp(s + ls - lf, suffix, lf) == 0)
        return xstrndup(s, ls - lf);
    return xstrdup(s);
}

bool ascii_equal_fold(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return false;
        a++; b++;
    }
    return *a == *b;
}
void ascii_lower_inplace(char *s) {
    for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}
char *trim_space_ascii_dup(const char *s) { return trim_space(s); }

bool contains_any(const char *s, const char *chars) {
    for (; *s; s++)
        if (strchr(chars, *s)) return true;
    return false;
}

bool contains_ascii_fold(const char *haystack, const char *needle_lower) {
    size_t nl = strlen(needle_lower);
    if (nl == 0) return true;
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nl && p[i] && tolower((unsigned char)p[i]) == (unsigned char)needle_lower[i]) i++;
        if (i == nl) return true;
    }
    return false;
}

StrList split_lines_clean(const char *value) {
    StrList out; sl_init(&out);
    const char *p = value;
    for (;;) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        /* Go: ReplaceAll("\r\n","\n") then TrimSpace per line; TrimSpace also
         * removes a lone trailing '\r', so trimming the raw slice matches. */
        char *line = xstrndup(p, len);
        char *t = trim_space(line);
        free(line);
        if (*t) sl_push_owned(&out, t); else free(t);
        if (!nl) break;
        p = nl + 1;
    }
    return out;
}

int64_t now_ms(void) { return (int64_t)GetTickCount64(); }

void log_timestamp_now(char out[16]) {
    SYSTEMTIME st;
    GetLocalTime(&st);
    snprintf(out, 16, "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
}

void set_err(char *err, size_t errlen, const char *fmt, ...) {
    if (!err || errlen == 0) return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

void set_err_win32(char *err, size_t errlen, const char *prefix, DWORD gle) {
    char msg[512];
    msg[0] = 0;
    DWORD n = FormatMessageA(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                             NULL, gle, MAKELANGID(LANG_NEUTRAL, SUBLANG_DEFAULT),
                             msg, (DWORD)sizeof(msg), NULL);
    if (n == 0) {
        snprintf(msg, sizeof(msg), "system error %lu", gle);
    } else {
        while (n > 0 && (msg[n - 1] == '\r' || msg[n - 1] == '\n' || msg[n - 1] == '.')) msg[--n] = 0;
        /* keep a trailing period out, matching terse log lines */
    }
    set_err(err, errlen, "%s%s (error %lu)", prefix, msg, gle);
}

char *exe_directory_utf8(void) {
    WCHAR buf[32768];
    DWORD n = GetModuleFileNameW(NULL, buf, 32768);
    if (n == 0 || n >= 32768) return NULL;
    buf[n] = 0;
    WCHAR *slash = NULL;
    for (WCHAR *p = buf; *p; p++) if (*p == L'\\') slash = p;
    if (!slash) return NULL;
    *slash = 0;
    return wide_to_utf8(buf);
}
