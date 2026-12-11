#include "divert_internal.h"
#include "divert_socks.h"
#include "json.h"
#include <string.h>
#include <stdio.h>
#include <ctype.h>

const char *const DIVERT_LOG_READY = "ready: apps=%v targets=%v SOCKS5=%s TCP relay=%d (IPv4 + IPv6)";
const char *const DIVERT_LOG_ROUTE = "proxy route=%s %s -> %s";
const char *const DIVERT_LOG_CLOSED = "closed %s: %v";
const char *const DIVERT_LOG_BYPASSED = "new connections bypassed: owner=%d queue=%d timeout=%d mapping=%d cache_exhausted=%d";

void divert_target_rule_init(DivertTargetRule *r) { memset(r, 0, sizeof(*r)); }
void divert_target_rule_free(DivertTargetRule *r) {
    sl_free(&r->ips);
    sl_free(&r->ports);
}
void divert_config_init(DivertConfig *c) { memset(c, 0, sizeof(*c)); }
void divert_config_free(DivertConfig *c) {
    sl_free(&c->apps);
    for (size_t i = 0; i < c->ntargets; i++) divert_target_rule_free(&c->targets[i]);
    free(c->targets);
    free(c->socks5);
    divert_config_init(c);
}
void divert_config_copy(DivertConfig *dst, const DivertConfig *src) {
    divert_config_init(dst);
    sl_copy_into(&dst->apps, &src->apps);
    dst->ntargets = src->ntargets;
    dst->targets = xmalloc(sizeof(DivertTargetRule) * (src->ntargets ? src->ntargets : 1));
    for (size_t i = 0; i < src->ntargets; i++) {
        divert_target_rule_init(&dst->targets[i]);
        sl_copy_into(&dst->targets[i].ips, &src->targets[i].ips);
        sl_copy_into(&dst->targets[i].ports, &src->targets[i].ports);
    }
    dst->socks5 = xstrdup(src->socks5 ? src->socks5 : "");
    dst->relay_port = src->relay_port;
    dst->connect_timeout_seconds = src->connect_timeout_seconds;
    dst->max_connections = src->max_connections;
}

/* ---- apps matching (Config.matches) ---- */
static char *slash_normalize(const char *s) {
    char *r = xstrdup(s);
    for (char *p = r; *p; p++) if (*p == '/') *p = '\\';
    return r;
}
bool divert_apps_match(const StrList *apps, const char *path_in) {
    char *path = slash_normalize(path_in);
    const char *base = path;
    for (const char *p = path; *p; p++) if (*p == '\\') base = p + 1;
    bool found = false;
    for (size_t i = 0; i < apps->len && !found; i++) {
        char *app = slash_normalize(apps->items[i]);
        const char *candidate = strchr(app, '\\') ? path : base;
        if (equal_fold(app, candidate)) found = true;
        free(app);
    }
    free(path);
    return found;
}

/* ---- normalization ---- */
static int normalize_config(DivertConfig *cfg, bool custom_handler,
                            DivertTargetSet *compiled_out, char *err, size_t errlen) {
    /* cfg is already a private snapshot copy the caller owns */
    if (divert_compile_targets(cfg->targets, cfg->ntargets, compiled_out, err, errlen) != 0)
        return -1;
    if (cfg->relay_port == 0) cfg->relay_port = 34010;
    if (cfg->connect_timeout_seconds == 0) cfg->connect_timeout_seconds = 10;
    if (cfg->max_connections == 0) cfg->max_connections = 4096;
    if (cfg->apps.len == 0) {
        set_err(err, errlen, "apps must not be empty");
        return -1;
    }
    for (size_t i = 0; i < cfg->apps.len; i++) {
        const char *app = cfg->apps.items[i];
        char *t = trim_space(app);
        /* Go also rejects an embedded NUL; C strings cannot carry one visible
         * to strlen-based code, so only emptiness/wildcards can trigger here. */
        bool bad = !*t || strchr(app, '*') || strchr(app, '?');
        free(t);
        if (bad) {
            set_err(err, errlen, "apps must contain executable names or full paths, without wildcards");
            return -1;
        }
    }
    if (!custom_handler) {
        AddrPort ap;
        if (!addrport_parse(cfg->socks5, &ap) || !ip_is_loopback(&ap.addr) || ap.port == 0) {
            set_err(err, errlen, "socks5 must be a numeric loopback IP:port");
            return -1;
        }
        if (ap.port == cfg->relay_port) {
            set_err(err, errlen, "socks5 and relay_port must differ");
            return -1;
        }
    }
    if (cfg->connect_timeout_seconds < 1 || cfg->connect_timeout_seconds > 120 ||
        cfg->max_connections < 1 || cfg->max_connections > 16000) {
        set_err(err, errlen, "invalid timeout (1..120) or max_connections (1..16000)");
        return -1;
    }
    return 0;
}

/* ---- routes compilation ---- */
static char *app_selector(const char *s) {
    char *r = slash_normalize(s);
    char *lo = lower_dup(r);
    free(r);
    return lo;
}
static const char *app_base(const char *s) {
    const char *base = s;
    for (const char *p = s; *p; p++) if (*p == '\\') base = p + 1;
    return base;
}

static void compiled_route_free(DivertCompiledRoute *r) {
    free(r->name);
    sl_free(&r->apps);
    divert_target_set_free(&r->targets);
}
static void compiled_routes_free(DivertCompiledRoute *routes, size_t n) {
    for (size_t i = 0; i < n; i++) compiled_route_free(&routes[i]);
    free(routes);
}

/* Built-in SOCKS handler context */
typedef struct {
    char *socks5;
    int timeout_ms;
} SocksCtx;

static int socks_handler(void *vctx, HANDLE cancel_event, SOCKET conn,
                         const AddrPort *target, char *err, size_t errlen) {
    SocksCtx *ctx = (SocksCtx *)vctx;
    SOCKET upstream = divert_dial_socks(cancel_event, ctx->socks5, target, ctx->timeout_ms, err, errlen);
    if (upstream == INVALID_SOCKET) return -1;
    int rc = divert_relay_tcp(cancel_event, conn, upstream, err, errlen);
    closesocket(upstream);
    return rc;
}

static void default_log(void *ctx, const char *format, const char *a1, const char *a2,
                        const char *a3, const char *a4, const char *a5) {
    (void)ctx; (void)format; (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
}

/* Render []string as Go %v: "[a b c]" */
static char *render_str_slice(const StrList *l) {
    StrBuf b; sb_init(&b);
    sb_putc(&b, '[');
    for (size_t i = 0; i < l->len; i++) sb_printf(&b, "%s%s", i ? " " : "", l->items[i]);
    sb_putc(&b, ']');
    return sb_finish(&b);
}
/* Render []TargetRule as Go %v: "[{[ip1 ip2] [p1]} ...]" */
static char *render_targets(const DivertTargetRule *rules, size_t n) {
    StrBuf b; sb_init(&b);
    sb_putc(&b, '[');
    for (size_t i = 0; i < n; i++) {
        if (i) sb_putc(&b, ' ');
        sb_putc(&b, '{');
        char *ips = render_str_slice(&rules[i].ips);
        char *ports = render_str_slice(&rules[i].ports);
        sb_printf(&b, "%s %s", ips, ports);
        free(ips); free(ports);
        sb_putc(&b, '}');
    }
    sb_putc(&b, ']');
    return sb_finish(&b);
}

void divert_log_ready(DivertProxy *p) {
    if (!p->logger) return;
    char *apps = render_str_slice(&p->apps);
    char *targets = render_targets(p->targets, p->ntargets);
    char port[16];
    snprintf(port, sizeof(port), "%u", p->relay_port);
    p->logger(p->logger_ctx, DIVERT_LOG_READY, apps, targets, p->socks5, port, NULL);
    free(apps);
    free(targets);
}
void divert_log_route_conn(DivertProxy *p, const char *route, const AddrPort *local, const AddrPort *remote) {
    if (!p->logger) return;
    char ls[160], rs[160];
    addrport_format(local, ls, sizeof(ls));
    addrport_format(remote, rs, sizeof(rs));
    p->logger(p->logger_ctx, DIVERT_LOG_ROUTE, route, ls, rs, NULL, NULL);
}
void divert_log_closed(DivertProxy *p, const AddrPort *remote, const char *err) {
    if (!p->logger) return;
    char rs[160];
    addrport_format(remote, rs, sizeof(rs));
    p->logger(p->logger_ctx, DIVERT_LOG_CLOSED, rs, err, NULL, NULL, NULL);
}
void divert_log_bypassed(DivertProxy *p, const uint64_t counts[5]) {
    if (!p->logger) return;
    char a[5][24];
    for (int i = 0; i < 5; i++) snprintf(a[i], sizeof(a[i]), "%llu", (unsigned long long)counts[i]);
    p->logger(p->logger_ctx, DIVERT_LOG_BYPASSED, a[0], a[1], a[2], a[3], a[4]);
}

const char *divert_select_route_internal(DivertProxy *p, const char *path, const AddrPort *remote) {
    if (p->nroutes == 0) {
        if (divert_apps_match(&p->apps, path) && divert_target_set_matches(&p->target_set, remote))
            return "default";
        return "";
    }
    for (size_t i = 0; i < p->nroutes; i++) {
        if (divert_apps_match(&p->routes[i].apps, path) &&
            divert_target_set_matches(&p->routes[i].targets, remote))
            return p->routes[i].name;
    }
    return "";
}

static const char *select_route_cb(void *ctx, const char *path, const AddrPort *remote) {
    return divert_select_route_internal((DivertProxy *)ctx, path, remote);
}
/* exposed for divert_run.c owner adapter */
const char *divert_proxy_select_route(void *ctx, const char *path, const AddrPort *remote) {
    return select_route_cb(ctx, path, remote);
}

int divert_handle_route(DivertProxy *p, HANDLE cancel_event, SOCKET conn,
                        const AddrPort *target, const char *route,
                        char *err, size_t errlen) {
    DivertHandlerFn handler = NULL;
    void *hctx = NULL;
    if (p->nroutes > 0) {
        for (size_t i = 0; i < p->nroutes; i++)
            if (strcmp(p->routes[i].name, route) == 0) {
                handler = p->routes[i].handler;
                hctx = p->routes[i].handler_ctx;
                break;
            }
    } else {
        handler = p->handler;
        hctx = p->handler_ctx;
    }
    int rc;
    if (!handler) {
        divert_reset_tcp(conn);
        set_err(err, errlen, "unknown connection route");
        rc = -1;
    } else {
        rc = handler(hctx, cancel_event, conn, target, err, errlen);
        /* On shutdown Go resets the connection (relayTCP's AfterFunc), so a
         * graceful close must not be used once cancellation was signaled. */
        if (rc != 0 || (cancel_event && WaitForSingleObject(cancel_event, 0) == WAIT_OBJECT_0))
            divert_reset_tcp(conn);
        else
            closesocket(conn);
    }
    return rc;
}

DivertProxy *divert_new(const DivertConfig *cfg_in, const DivertOptions *opts, char *err, size_t errlen) {
    DivertConfig cfg;
    divert_config_copy(&cfg, cfg_in);
    DivertProxy *p = xmalloc(sizeof(*p));
    memset(p, 0, sizeof(*p));
    p->ready_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    p->cancel_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    DivertCompiledRoute *compiled = NULL;
    size_t ncompiled = 0;
    DivertTargetRule *flat_targets = NULL;
    size_t nflat = 0;
    if (opts && opts->nroutes > 0) {
        if (cfg.apps.len > 0 || cfg.ntargets > 0 || (cfg.socks5 && cfg.socks5[0]) || (opts && opts->handler)) {
            set_err(err, errlen, "Routes cannot be combined with Apps, Targets, SOCKS5 or Handler");
            goto fail;
        }
        if (opts->nroutes > 32) {
            set_err(err, errlen, "at most 32 routes are supported");
            goto fail;
        }
        compiled = xmalloc(sizeof(DivertCompiledRoute) * opts->nroutes);
        memset(compiled, 0, sizeof(DivertCompiledRoute) * opts->nroutes);
        size_t flat_cap = 0;
        for (size_t ri = 0; ri < opts->nroutes; ri++) {
            const DivertRoute *r = &opts->routes[ri];
            char *tname = r->name ? trim_space(r->name) : xstrdup("");
            bool bad_name = !r->name || !*tname;
            free(tname);
            bool dup = false;
            for (size_t k = 0; k < ncompiled; k++)
                if (r->name && strcmp(compiled[k].name, r->name) == 0) dup = true;
            if (bad_name || dup || !r->handler) {
                set_err(err, errlen, "routes require unique nonempty names and nonnil handlers");
                goto fail_routes;
            }
            DivertConfig sub;
            divert_config_init(&sub);
            sl_copy_into(&sub.apps, &r->apps);
            sub.ntargets = r->ntargets;
            sub.targets = xmalloc(sizeof(DivertTargetRule) * (r->ntargets ? r->ntargets : 1));
            for (size_t k = 0; k < r->ntargets; k++) {
                divert_target_rule_init(&sub.targets[k]);
                sl_copy_into(&sub.targets[k].ips, &r->targets[k].ips);
                sl_copy_into(&sub.targets[k].ports, &r->targets[k].ports);
            }
            sub.socks5 = xstrdup("");
            DivertTargetSet sub_targets;
            memset(&sub_targets, 0, sizeof(sub_targets));
            char nerr[1024];
            if (normalize_config(&sub, true, &sub_targets, nerr, sizeof(nerr)) != 0) {
                set_err(err, errlen, "route \"%s\": %s", r->name, nerr);
                divert_config_free(&sub);
                divert_target_set_free(&sub_targets);
                goto fail_routes;
            }
            /* overlap check against previously compiled routes */
            for (size_t ai = 0; ai < sub.apps.len; ai++) {
                char *key = app_selector(sub.apps.items[ai]);
                for (size_t k = 0; k < ncompiled; k++) {
                    for (size_t bi = 0; bi < compiled[k].apps.len; bi++) {
                        char *prev = app_selector(compiled[k].apps.items[bi]);
                        bool overlap = equal_fold(key, prev) ||
                            (equal_fold(app_base(key), app_base(prev)) &&
                             (!strchr(key, '\\') || !strchr(prev, '\\')));
                        if (overlap && strcmp(compiled[k].name, r->name) != 0) {
                            set_err(err, errlen, "app \"%s\" overlaps routes \"%s\" and \"%s\"",
                                    sub.apps.items[ai], compiled[k].name, r->name);
                            free(key);
                            free(prev);
                            divert_config_free(&sub);
                            divert_target_set_free(&sub_targets);
                            goto fail_routes;
                        }
                        free(prev);
                    }
                }
                free(key);
            }
            DivertCompiledRoute *cr = &compiled[ncompiled];
            cr->name = xstrdup(r->name);
            sl_copy_into(&cr->apps, &sub.apps);
            cr->targets = sub_targets;
            cr->handler = r->handler;
            cr->handler_ctx = r->handler_ctx;
            ncompiled++;
            /* flatten apps */
            for (size_t ai = 0; ai < sub.apps.len; ai++) sl_push(&cfg.apps, sub.apps.items[ai]);
            /* flatten targets: empty -> one empty rule */
            if (sub.ntargets == 0) {
                if (nflat == flat_cap) { flat_cap = flat_cap ? flat_cap * 2 : 8; flat_targets = xrealloc(flat_targets, sizeof(DivertTargetRule) * flat_cap); }
                divert_target_rule_init(&flat_targets[nflat++]);
            } else {
                for (size_t ti = 0; ti < sub.ntargets; ti++) {
                    if (nflat == flat_cap) { flat_cap = flat_cap ? flat_cap * 2 : 8; flat_targets = xrealloc(flat_targets, sizeof(DivertTargetRule) * flat_cap); }
                    divert_target_rule_init(&flat_targets[nflat]);
                    sl_copy_into(&flat_targets[nflat].ips, &sub.targets[ti].ips);
                    sl_copy_into(&flat_targets[nflat].ports, &sub.targets[ti].ports);
                    nflat++;
                }
            }
            divert_config_free(&sub);
        }
        /* total filter budget check (result discarded, err propagated) */
        {
            DivertTargetSet tmp;
            if (divert_compile_targets(flat_targets, nflat, &tmp, err, errlen) != 0) {
                for (size_t i = 0; i < nflat; i++) divert_target_rule_free(&flat_targets[i]);
                free(flat_targets);
                goto fail_routes;
            }
            divert_target_set_free(&tmp);
        }
        for (size_t i = 0; i < nflat; i++) divert_target_rule_free(&flat_targets[i]);
        free(flat_targets);
        flat_targets = NULL;
        nflat = 0;
        /* cfg.Targets becomes flat list */
        cfg.ntargets = 0;
        cfg.targets = NULL;
    }
    if (opts && opts->handler && cfg.socks5 && cfg.socks5[0]) {
        set_err(err, errlen, "specify either SOCKS5 or Handler, not both");
        goto fail_routes;
    }
    {
        DivertTargetSet compiled_targets;
        memset(&compiled_targets, 0, sizeof(compiled_targets));
        bool custom = (opts && opts->handler) || ncompiled > 0;
        if (normalize_config(&cfg, custom, &compiled_targets, err, errlen) != 0) {
            divert_target_set_free(&compiled_targets);
            goto fail_routes;
        }
        p->target_set = compiled_targets;
    }
    /* snapshot into proxy */
    sl_copy_into(&p->apps, &cfg.apps);
    p->ntargets = cfg.ntargets;
    p->targets = cfg.targets;      /* ownership move */
    cfg.targets = NULL;
    cfg.ntargets = 0;
    p->socks5 = cfg.socks5 ? cfg.socks5 : xstrdup("");
    cfg.socks5 = NULL;
    p->relay_port = cfg.relay_port;
    p->connect_timeout_seconds = cfg.connect_timeout_seconds;
    p->max_connections = cfg.max_connections;
    if (ncompiled > 0) {
        p->routes = compiled;
        p->nroutes = ncompiled;
        compiled = NULL;
        ncompiled = 0;
    }
    if (opts && opts->dll_dir && opts->dll_dir[0]) {
        p->dll_dir = xstrdup(opts->dll_dir);
    } else {
        p->dll_dir = exe_directory_utf8();
        if (!p->dll_dir) p->dll_dir = xstrdup(".");
    }
    if (opts && opts->logger) {
        p->logger = opts->logger;
        p->logger_ctx = opts->logger_ctx;
    } else {
        p->logger = default_log;
        p->logger_ctx = NULL;
    }
    if (opts && opts->handler) {
        p->handler = opts->handler;
        p->handler_ctx = opts->handler_ctx;
    } else if (ncompiled == 0 && p->nroutes == 0) {
        SocksCtx *ctx = xmalloc(sizeof(*ctx));
        ctx->socks5 = xstrdup(p->socks5);
        ctx->timeout_ms = p->connect_timeout_seconds * 1000;
        p->default_handler_ctx = ctx;
        p->handler = socks_handler;
        p->handler_ctx = ctx;
    }
    divert_config_free(&cfg);
    return p;

fail_routes:
    compiled_routes_free(compiled, ncompiled);
    if (flat_targets) {
        for (size_t i = 0; i < nflat; i++) divert_target_rule_free(&flat_targets[i]);
        free(flat_targets);
    }
fail:
    divert_config_free(&cfg);
    if (p->ready_event) CloseHandle(p->ready_event);
    if (p->cancel_event) CloseHandle(p->cancel_event);
    free(p);
    return NULL;
}

void divert_free(DivertProxy *p) {
    if (!p) return;
    sl_free(&p->apps);
    for (size_t i = 0; i < p->ntargets; i++) divert_target_rule_free(&p->targets[i]);
    free(p->targets);
    divert_target_set_free(&p->target_set);
    compiled_routes_free(p->routes, p->nroutes);
    free(p->socks5);
    free(p->dll_dir);
    if (p->default_handler_ctx) {
        SocksCtx *ctx = (SocksCtx *)p->default_handler_ctx;
        free(ctx->socks5);
        free(ctx);
    }
    if (p->ready_event) CloseHandle(p->ready_event);
    if (p->cancel_event) CloseHandle(p->cancel_event);
    free(p);
}

HANDLE divert_ready_event(DivertProxy *p) { return p->ready_event; }
HANDLE divert_cancel_event(DivertProxy *p) { return p->cancel_event; }
void divert_cancel(DivertProxy *p) { SetEvent(p->cancel_event); }

int divert_run(DivertProxy *p, char *err, size_t errlen) {
    if (!p) { set_err(err, errlen, "context must not be nil"); return -1; }
    if (InterlockedExchange(&p->started, 1) != 0) {
        set_err(err, errlen, "app-divert Proxy can only run once");
        return -1;
    }
    if (WaitForSingleObject(p->cancel_event, 0) == WAIT_OBJECT_0)
        return 0; /* canceled before startup: Go returns nil without opening */
    return divert_run_internal(p, err, errlen);
}

const char *divert_debug_select_route(DivertProxy *p, const char *process_path, const AddrPort *remote) {
    return divert_select_route_internal(p, process_path, remote);
}
bool divert_debug_targets_match(DivertProxy *p, const AddrPort *target) {
    return divert_target_set_matches(&p->target_set, target);
}

/* ---- LoadConfig (strict standalone CLI JSON) ---- */
static int json_to_strlist(const JsonVal *v, StrList *out, char *err, size_t errlen) {
    sl_init(out);
    if (!v || v->type == J_NULL) return 0;
    if (v->type != J_ARRAY) {
        set_err(err, errlen, "json: cannot unmarshal into slice");
        return -1;
    }
    for (size_t i = 0; i < v->len; i++) {
        if (v->items[i]->type != J_STRING) {
            set_err(err, errlen, "json: cannot unmarshal into string");
            return -1;
        }
        sl_push(out, v->items[i]->string);
    }
    return 0;
}

static bool parse_json_int(const char *raw, long long *out) {
    const char *p = raw;
    if (*p == '-') p++;
    if (!*p) return false;
    for (; *p; p++) if (!isdigit((unsigned char)*p)) return false;
    *out = strtoll(raw, NULL, 10);
    return true;
}

int divert_config_load_file(const char *path, DivertConfig *out, char *err, size_t errlen) {
    divert_config_init(out);
    FILE *f = fopen(path, "rb");
    if (!f) {
        set_err_win32(err, errlen, "open config: ", GetLastError());
        return -1;
    }
    StrBuf b; sb_init(&b);
    char chunk[8192];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) sb_putn(&b, chunk, n);
    fclose(f);
    char *text = sb_finish(&b);
    const char *end = NULL;
    char jerr[512];
    JsonVal *root = json_parse_one(text, &end, jerr, sizeof(jerr));
    if (!root) {
        set_err(err, errlen, "%s", jerr);
        free(text);
        return -1;
    }
    /* trailing check */
    {
        const char *p = end;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p) {
            set_err(err, errlen, "config must contain one JSON object");
            json_free(root);
            free(text);
            return -1;
        }
    }
    DivertConfig tmp;
    divert_config_init(&tmp);
    tmp.socks5 = xstrdup("");
    if (root->type != J_NULL) {
        if (root->type != J_OBJECT) {
            set_err(err, errlen, "json: cannot unmarshal into Config");
            json_free(root);
            free(text);
            divert_config_free(&tmp);
            return -1;
        }
        static const char *allowed[] = {"apps", "targets", "socks5", "relay_port", "connect_timeout_seconds", "max_connections"};
        for (size_t i = 0; i < root->plen; i++) {
            bool known = false;
            for (size_t k = 0; k < sizeof(allowed) / sizeof(allowed[0]); k++)
                if (ascii_equal_fold(root->pairs[i].key, allowed[k])) known = true;
            if (!known) {
                set_err(err, errlen, "json: unknown field \"%s\"", root->pairs[i].key);
                json_free(root);
                free(text);
                divert_config_free(&tmp);
                return -1;
            }
        }
        const JsonVal *v;
        if ((v = json_obj_get_fold(root, "apps")) != NULL) {
            if (json_to_strlist(v, &tmp.apps, err, errlen) != 0) goto fail;
        }
        if ((v = json_obj_get_fold(root, "socks5")) != NULL) {
            if (v->type == J_STRING) { free(tmp.socks5); tmp.socks5 = xstrdup(v->string); }
            else if (v->type != J_NULL) { set_err(err, errlen, "json: cannot unmarshal into string"); goto fail; }
        }
        if ((v = json_obj_get_fold(root, "relay_port")) != NULL && v->type != J_NULL) {
            long long x;
            if (v->type != J_NUMBER || !parse_json_int(v->string, &x) || x < 0 || x > 65535) {
                set_err(err, errlen, "json: cannot unmarshal number into uint16");
                goto fail;
            }
            tmp.relay_port = (uint16_t)x;
        }
        if ((v = json_obj_get_fold(root, "connect_timeout_seconds")) != NULL && v->type != J_NULL) {
            long long x;
            if (v->type != J_NUMBER || !parse_json_int(v->string, &x)) { set_err(err, errlen, "json: cannot unmarshal number into int"); goto fail; }
            tmp.connect_timeout_seconds = (int)x;
        }
        if ((v = json_obj_get_fold(root, "max_connections")) != NULL && v->type != J_NULL) {
            long long x;
            if (v->type != J_NUMBER || !parse_json_int(v->string, &x)) { set_err(err, errlen, "json: cannot unmarshal number into int"); goto fail; }
            tmp.max_connections = (int)x;
        }
        if ((v = json_obj_get_fold(root, "targets")) != NULL && v->type != J_NULL) {
            if (v->type != J_ARRAY) { set_err(err, errlen, "json: cannot unmarshal into targets"); goto fail; }
            tmp.ntargets = v->len;
            tmp.targets = xmalloc(sizeof(DivertTargetRule) * (v->len ? v->len : 1));
            for (size_t i = 0; i < v->len; i++) {
                divert_target_rule_init(&tmp.targets[i]);
                const JsonVal *rule = v->items[i];
                if (rule->type != J_OBJECT) { set_err(err, errlen, "json: cannot unmarshal into TargetRule"); goto fail; }
                for (size_t k = 0; k < rule->plen; k++) {
                    if (!ascii_equal_fold(rule->pairs[k].key, "ips") &&
                        !ascii_equal_fold(rule->pairs[k].key, "ports")) {
                        set_err(err, errlen, "json: unknown field \"%s\"", rule->pairs[k].key);
                        goto fail;
                    }
                }
                const JsonVal *ips = json_obj_get_fold(rule, "ips");
                const JsonVal *ports = json_obj_get_fold(rule, "ports");
                char e2[512];
                if (ips && json_to_strlist(ips, &tmp.targets[i].ips, e2, sizeof(e2)) != 0) { set_err(err, errlen, "%s", e2); goto fail; }
                if (ports && json_to_strlist(ports, &tmp.targets[i].ports, e2, sizeof(e2)) != 0) { set_err(err, errlen, "%s", e2); goto fail; }
            }
        }
    }
    /* normalized(false) */
    {
        DivertTargetSet compiled;
        memset(&compiled, 0, sizeof(compiled));
        if (normalize_config(&tmp, false, &compiled, err, errlen) != 0) {
            divert_target_set_free(&compiled);
            goto fail;
        }
        divert_target_set_free(&compiled);
    }
    *out = tmp;
    json_free(root);
    free(text);
    return 0;
fail:
    divert_config_free(&tmp);
    json_free(root);
    free(text);
    return -1;
}
