#include "domain.h"
#include <string.h>
#include <stdlib.h>

static int cmp_str(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

char *normalize_domain(const char *domain_in, char *err, size_t errlen) {
    char *trimmed = trim_space(domain_in);
    char *lowered = lower_dup(trimmed);
    free(trimmed);
    /* TrimSuffix "." (single) */
    char *domain = trim_suffix_dup(lowered, ".");
    free(lowered);
    bool wildcard = has_prefix(domain, "*.");
    const char *body = wildcard ? domain + 2 : domain;
    size_t len = strlen(body);
    if (len == 0 || len > 253 || contains_any(body, "/:*?\\% ")) {
        set_err(err, errlen, "请输入完整域名，例如 example.com；仅支持可选的 *.（子域名）前缀");
        free(domain);
        return NULL;
    }
    IpAddr ip;
    if (ip_parse(body, &ip)) {
        set_err(err, errlen, "此处填写域名，不填写 IP 地址");
        free(domain);
        return NULL;
    }
    /* labels */
    size_t labels = 1;
    for (size_t i = 0; i < len; i++) if (body[i] == '.') labels++;
    if (labels < 2) {
        set_err(err, errlen, "请输入带后缀的完整域名，例如 example.com");
        free(domain);
        return NULL;
    }
    const char *p = body;
    for (;;) {
        const char *dot = strchr(p, '.');
        size_t llen = dot ? (size_t)(dot - p) : strlen(p);
        if (llen == 0 || llen > 63 || p[0] == '-' || p[llen - 1] == '-') {
            set_err(err, errlen, "域名格式无效");
            free(domain);
            return NULL;
        }
        for (size_t i = 0; i < llen; i++) {
            char c = p[i];
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-')) {
                set_err(err, errlen, "域名请使用 ASCII、数字、连字符或 punycode 格式");
                free(domain);
                return NULL;
            }
        }
        if (!dot) break;
        p = dot + 1;
    }
    if (wildcard) {
        char *r = xasprintf("*.%s", body);
        free(domain);
        return r;
    }
    return domain;
}

int domain_compile_list(const StrList *domains, DomainMatcher *out, char *err, size_t errlen) {
    memset(out, 0, sizeof(*out));
    sl_init(&out->exact);
    sl_init(&out->suffixes);
    for (size_t i = 0; i < domains->len; i++) {
        char *nd = normalize_domain(domains->items[i], err, errlen);
        if (!nd) {
            domain_matcher_free(out);
            return -1;
        }
        if (has_prefix(nd, "*.")) sl_push(&out->suffixes, nd + 2);
        else sl_push(&out->exact, nd);
        free(nd);
    }
    if (out->suffixes.len > 1)
        qsort(out->suffixes.items, out->suffixes.len, sizeof(char *), cmp_str);
    return 0;
}

int domain_compile(const char *const *domains, size_t n, DomainMatcher *out, char *err, size_t errlen) {
    StrList tmp;
    sl_init(&tmp);
    for (size_t i = 0; i < n; i++) sl_push(&tmp, domains[i] ? domains[i] : "");
    int rc = domain_compile_list(&tmp, out, err, errlen);
    sl_free(&tmp);
    return rc;
}

void domain_matcher_free(DomainMatcher *m) {
    sl_free(&m->exact);
    sl_free(&m->suffixes);
}

bool domain_matcher_empty(const DomainMatcher *m) {
    return m->exact.len == 0 && m->suffixes.len == 0;
}

bool domain_matches(const DomainMatcher *m, const char *host_in) {
    if (domain_matcher_empty(m)) return true;
    char *trimmed = trim_space(host_in);
    char *lowered = lower_dup(trimmed);
    free(trimmed);
    char *host = trim_suffix_dup(lowered, ".");
    free(lowered);
    bool result = false;
    if (*host) {
        for (size_t i = 0; i < m->exact.len && !result; i++)
            if (strcmp(m->exact.items[i], host) == 0) result = true;
        for (size_t i = 0; i < m->suffixes.len && !result; i++) {
            char *suf = xasprintf(".%s", m->suffixes.items[i]);
            if (has_suffix(host, suf)) result = true;
            free(suf);
        }
    }
    free(host);
    return result;
}
