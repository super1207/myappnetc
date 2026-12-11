#include "json.h"
#include <string.h>
#include <ctype.h>

typedef struct {
    const char *p;
    char *err;
    size_t errlen;
    bool failed;
} Parser;

static JsonVal *new_val(JsonType t) {
    JsonVal *v = xmalloc(sizeof(JsonVal));
    memset(v, 0, sizeof(*v));
    v->type = t;
    return v;
}
void json_free(JsonVal *v) {
    if (!v) return;
    free(v->string);
    for (size_t i = 0; i < v->len; i++) json_free(v->items[i]);
    free(v->items);
    for (size_t i = 0; i < v->plen; i++) { free(v->pairs[i].key); json_free(v->pairs[i].value); }
    free(v->pairs);
    free(v);
}
static void arr_push(JsonVal *v, JsonVal *item) {
    if (v->len == v->cap) {
        v->cap = v->cap ? v->cap * 2 : 8;
        v->items = xrealloc(v->items, v->cap * sizeof(JsonVal *));
    }
    v->items[v->len++] = item;
}
static void obj_push(JsonVal *v, char *key, JsonVal *value) {
    if (v->plen == v->pcap) {
        v->pcap = v->pcap ? v->pcap * 2 : 8;
        v->pairs = xrealloc(v->pairs, v->pcap * sizeof(JsonPair));
    }
    v->pairs[v->plen].key = key;
    v->pairs[v->plen].value = value;
    v->plen++;
}

static void skip_ws(Parser *ps) {
    while (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r') ps->p++;
}
static void fail(Parser *ps, const char *msg) {
    if (!ps->failed) {
        set_err(ps->err, ps->errlen, "%s", msg);
        ps->failed = true;
    }
}

static bool parse_hex4(Parser *ps, uint32_t *out) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        char c = ps->p[i];
        int h;
        if (c >= '0' && c <= '9') h = c - '0';
        else if (c >= 'a' && c <= 'f') h = c - 'a' + 10;
        else if (c >= 'A' && c <= 'F') h = c - 'A' + 10;
        else { fail(ps, "invalid character in \\u escape"); return false; }
        v = (v << 4) | (uint32_t)h;
    }
    ps->p += 4;
    *out = v;
    return true;
}

/* Parse a JSON string starting at '"'. Returns decoded UTF-8 (malloc'd). */
static char *parse_string_raw(Parser *ps) {
    if (*ps->p != '"') { fail(ps, "expected string"); return NULL; }
    ps->p++;
    StrBuf b; sb_init(&b);
    for (;;) {
        unsigned char c = (unsigned char)*ps->p;
        if (c == 0) { fail(ps, "unexpected end of JSON input"); sb_free(&b); return NULL; }
        if (c == '"') { ps->p++; break; }
        if (c == '\\') {
            ps->p++;
            char e = *ps->p;
            if (!e) { fail(ps, "unexpected end of JSON input"); sb_free(&b); return NULL; }
            ps->p++;
            switch (e) {
            case '"': sb_putc(&b, '"'); break;
            case '\\': sb_putc(&b, '\\'); break;
            case '/': sb_putc(&b, '/'); break;
            case 'b': sb_putc(&b, '\b'); break;
            case 'f': sb_putc(&b, '\f'); break;
            case 'n': sb_putc(&b, '\n'); break;
            case 'r': sb_putc(&b, '\r'); break;
            case 't': sb_putc(&b, '\t'); break;
            case 'u': {
                uint32_t v;
                if (!parse_hex4(ps, &v)) { sb_free(&b); return NULL; }
                if (v >= 0xD800 && v <= 0xDBFF) {
                    /* possible surrogate pair */
                    const char *save = ps->p;
                    if (ps->p[0] == '\\' && ps->p[1] == 'u') {
                        ps->p += 2;
                        uint32_t lo;
                        if (!parse_hex4(ps, &lo)) { sb_free(&b); return NULL; }
                        if (lo >= 0xDC00 && lo <= 0xDFFF) {
                            v = 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00);
                        } else {
                            ps->p = save;
                            v = 0xFFFD;
                        }
                    } else v = 0xFFFD;
                } else if (v >= 0xDC00 && v <= 0xDFFF) {
                    v = 0xFFFD;
                }
                char enc[4];
                int m = utf8_encode(v, enc);
                sb_putn(&b, enc, (size_t)m);
                break;
            }
            default:
                fail(ps, "invalid character in string escape code");
                sb_free(&b); return NULL;
            }
            continue;
        }
        if (c < 0x20) { fail(ps, "invalid character in string literal"); sb_free(&b); return NULL; }
        /* Go replaces invalid UTF-8 bytes with U+FFFD; copy valid sequences as-is,
         * otherwise emit replacement char and advance one byte. */
        uint32_t cp;
        int n = utf8_decode(ps->p, &cp);
        if (cp == 0xFFFD && c >= 0x80 && n == 1) {
            char enc[4]; int m = utf8_encode(0xFFFD, enc);
            sb_putn(&b, enc, (size_t)m);
            ps->p += 1;
        } else {
            sb_putn(&b, ps->p, (size_t)n);
            ps->p += n;
        }
    }
    return sb_finish(&b);
}

static JsonVal *parse_value(Parser *ps, int depth);

static JsonVal *parse_number(Parser *ps) {
    const char *start = ps->p;
    if (*ps->p == '-') ps->p++;
    if (*ps->p == '0') ps->p++;
    else if (isdigit((unsigned char)*ps->p)) { while (isdigit((unsigned char)*ps->p)) ps->p++; }
    else { fail(ps, "invalid number"); return NULL; }
    if (*ps->p == '.') {
        ps->p++;
        if (!isdigit((unsigned char)*ps->p)) { fail(ps, "invalid number"); return NULL; }
        while (isdigit((unsigned char)*ps->p)) ps->p++;
    }
    if (*ps->p == 'e' || *ps->p == 'E') {
        ps->p++;
        if (*ps->p == '+' || *ps->p == '-') ps->p++;
        if (!isdigit((unsigned char)*ps->p)) { fail(ps, "invalid number"); return NULL; }
        while (isdigit((unsigned char)*ps->p)) ps->p++;
    }
    JsonVal *v = new_val(J_NUMBER);
    v->string = xstrndup(start, (size_t)(ps->p - start));
    return v;
}

static JsonVal *parse_array(Parser *ps, int depth) {
    JsonVal *v = new_val(J_ARRAY);
    ps->p++; /* [ */
    skip_ws(ps);
    if (*ps->p == ']') { ps->p++; return v; }
    for (;;) {
        JsonVal *item = parse_value(ps, depth + 1);
        if (!item) { json_free(v); return NULL; }
        arr_push(v, item);
        skip_ws(ps);
        if (*ps->p == ',') { ps->p++; continue; }
        if (*ps->p == ']') { ps->p++; break; }
        fail(ps, "invalid character after array element");
        json_free(v);
        return NULL;
    }
    return v;
}

static JsonVal *parse_object(Parser *ps, int depth) {
    JsonVal *v = new_val(J_OBJECT);
    ps->p++; /* { */
    skip_ws(ps);
    if (*ps->p == '}') { ps->p++; return v; }
    for (;;) {
        skip_ws(ps);
        char *key = parse_string_raw(ps);
        if (!key) { json_free(v); return NULL; }
        skip_ws(ps);
        if (*ps->p != ':') { fail(ps, "invalid character after object key"); free(key); json_free(v); return NULL; }
        ps->p++;
        JsonVal *value = parse_value(ps, depth + 1);
        if (!value) { free(key); json_free(v); return NULL; }
        obj_push(v, key, value);
        skip_ws(ps);
        if (*ps->p == ',') { ps->p++; continue; }
        if (*ps->p == '}') { ps->p++; break; }
        fail(ps, "invalid character after object key:value pair");
        json_free(v);
        return NULL;
    }
    return v;
}

static JsonVal *parse_value(Parser *ps, int depth) {
    if (depth > 500) { fail(ps, "nesting too deep"); return NULL; }
    skip_ws(ps);
    char c = *ps->p;
    if (c == '{') return parse_object(ps, depth);
    if (c == '[') return parse_array(ps, depth);
    if (c == '"') {
        char *s = parse_string_raw(ps);
        if (!s) return NULL;
        JsonVal *v = new_val(J_STRING);
        v->string = s;
        return v;
    }
    if (c == 't' && strncmp(ps->p, "true", 4) == 0) { ps->p += 4; JsonVal *v = new_val(J_BOOL); v->boolean = true; return v; }
    if (c == 'f' && strncmp(ps->p, "false", 5) == 0) { ps->p += 5; JsonVal *v = new_val(J_BOOL); v->boolean = false; return v; }
    if (c == 'n' && strncmp(ps->p, "null", 4) == 0) { ps->p += 4; return new_val(J_NULL); }
    if (c == '-' || isdigit((unsigned char)c)) return parse_number(ps);
    if (c == 0) fail(ps, "unexpected end of JSON input");
    else fail(ps, "invalid character looking for beginning of value");
    return NULL;
}

JsonVal *json_parse_one(const char *text, const char **end_out, char *err, size_t errlen) {
    Parser ps; ps.p = text; ps.err = err; ps.errlen = errlen; ps.failed = false;
    if (err && errlen) err[0] = 0;
    skip_ws(&ps);
    if (*ps.p == 0) {
        set_err(err, errlen, "EOF");
        if (end_out) *end_out = ps.p;
        return NULL;
    }
    JsonVal *v = parse_value(&ps, 0);
    if (end_out) *end_out = ps.p;
    return v;
}

JsonVal *json_parse(const char *text, char *err, size_t errlen) {
    const char *end = NULL;
    JsonVal *v = json_parse_one(text, &end, err, errlen);
    if (!v) return NULL;
    while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r') end++;
    if (*end) {
        set_err(err, errlen, "trailing data after JSON value");
        json_free(v);
        return NULL;
    }
    return v;
}

const JsonVal *json_obj_get_exact(const JsonVal *obj, const char *key) {
    if (!obj || obj->type != J_OBJECT) return NULL;
    for (size_t i = obj->plen; i-- > 0;)
        if (strcmp(obj->pairs[i].key, key) == 0) return obj->pairs[i].value;
    return NULL;
}
const JsonVal *json_obj_get_fold(const JsonVal *obj, const char *key) {
    /* Sequential assignment like encoding/json: the last pair whose key
     * matches exactly or case-insensitively wins. */
    if (!obj || obj->type != J_OBJECT) return NULL;
    const JsonVal *result = NULL;
    for (size_t i = 0; i < obj->plen; i++)
        if (strcmp(obj->pairs[i].key, key) == 0 || ascii_equal_fold(obj->pairs[i].key, key))
            result = obj->pairs[i].value;
    return result;
}

void json_escape_into(StrBuf *b, const char *s) {
    sb_putc(b, '"');
    const char *p = s;
    while (*p) {
        uint32_t cp;
        int n = utf8_decode(p, &cp);
        unsigned char c = (unsigned char)*p;
        if (cp == 0xFFFD && c >= 0x80 && n == 1) {
            sb_puts(b, "\\ufffd");
            p += 1;
            continue;
        }
        switch (cp) {
        case '"': sb_puts(b, "\\\""); break;
        case '\\': sb_puts(b, "\\\\"); break;
        case '\n': sb_puts(b, "\\n"); break;
        case '\r': sb_puts(b, "\\r"); break;
        case '\t': sb_puts(b, "\\t"); break;
        case '<': sb_puts(b, "\\u003c"); break;
        case '>': sb_puts(b, "\\u003e"); break;
        case '&': sb_puts(b, "\\u0026"); break;
        case 0x2028: sb_puts(b, "\\u2028"); break;
        case 0x2029: sb_puts(b, "\\u2029"); break;
        default:
            if (cp < 0x20) sb_printf(b, "\\u%04x", cp);
            else sb_putn(b, p, (size_t)n);
            break;
        }
        p += n;
    }
    sb_putc(b, '"');
}
