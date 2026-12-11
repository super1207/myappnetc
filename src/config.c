#include "config.h"
#include "domain.h"
#include "json.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <errno.h>

void user_config_init(UserConfig *c) {
    memset(c, 0, sizeof(*c));
    sl_init(&c->apps);
    sl_init(&c->domains);
    c->socks5 = xstrdup("127.0.0.1:7890");
}
void user_config_free(UserConfig *c) {
    sl_free(&c->apps);
    sl_free(&c->domains);
    free(c->socks5);
    user_config_init(c);
}
void user_config_copy(UserConfig *dst, const UserConfig *src) {
    user_config_init(dst);
    sl_free(&dst->apps);
    sl_copy_into(&dst->apps, &src->apps);
    sl_free(&dst->domains);
    sl_copy_into(&dst->domains, &src->domains);
    free(dst->socks5);
    dst->socks5 = xstrdup(src->socks5 ? src->socks5 : "");
    dst->relay_port = src->relay_port;
    dst->dark_theme = src->dark_theme;
    dst->legacy_filters_cleared = src->legacy_filters_cleared;
}
void user_config_set_socks5(UserConfig *c, const char *s) {
    free(c->socks5);
    c->socks5 = xstrdup(s);
}

static StrList clean_list(const StrList *in) {
    StrList out; sl_init(&out);
    for (size_t i = 0; i < in->len; i++) {
        char *t = trim_space(in->items[i]);
        if (*t) sl_push_owned(&out, t);
        else free(t);
    }
    return out;
}

void user_config_clean(UserConfig *c) {
    StrList apps = clean_list(&c->apps);
    sl_free(&c->apps);
    c->apps = apps;
    StrList domains = clean_list(&c->domains);
    sl_free(&c->domains);
    c->domains = domains;
    char *t = trim_space(c->socks5);
    free(c->socks5);
    if (*t) c->socks5 = t;
    else { free(t); c->socks5 = xstrdup("127.0.0.1:7890"); }
}

static int cmp_qsort(const void *a, const void *b) {
    return strcmp(*(char *const *)a, *(char *const *)b);
}

int validate_user_config(UserConfig *cfg, char *err, size_t errlen) {
    cfg->legacy_filters_cleared = false;
    user_config_clean(cfg);
    if (cfg->apps.len == 0) {
        set_err(err, errlen, "请至少添加一个应用程序文件名或完整路径");
        return -1;
    }
    if (cfg->relay_port != 0) {
        if (cfg->relay_port < 1 || cfg->relay_port > 65535) {
            set_err(err, errlen, "本地中继端口必须在 1-65535 之间；留空则自动选择");
            return -1;
        }
        AddrPort ap;
        if (addrport_parse(cfg->socks5, &ap) && (long long)ap.port == cfg->relay_port) {
            set_err(err, errlen, "本地中继端口不能与 SOCKS5 端口相同");
            return -1;
        }
    }
    if (cfg->domains.len > 32) {
        set_err(err, errlen, "域名列表最多支持 32 项");
        return -1;
    }
    for (size_t i = 0; i < cfg->domains.len; i++) {
        char derr[512];
        char *nd = normalize_domain(cfg->domains.items[i], derr, sizeof(derr));
        if (!nd) {
            set_err(err, errlen, "第 %zu 个域名无效：%s", i + 1, derr);
            return -1;
        }
        free(cfg->domains.items[i]);
        cfg->domains.items[i] = nd;
    }
    /* uniqueSorted */
    if (cfg->domains.len > 1) {
        qsort(cfg->domains.items, cfg->domains.len, sizeof(char *), cmp_qsort);
        size_t w = 1;
        for (size_t r = 1; r < cfg->domains.len; r++) {
            if (strcmp(cfg->domains.items[r], cfg->domains.items[w - 1]) != 0)
                cfg->domains.items[w++] = cfg->domains.items[r];
            else
                free(cfg->domains.items[r]);
        }
        cfg->domains.len = w;
    }
    return 0;
}

char *default_config_path(char *err, size_t errlen) {
    char *dir = exe_directory_utf8();
    if (!dir) {
        set_err_win32(err, errlen, "定位程序目录：", GetLastError());
        return NULL;
    }
    char *r = xasprintf("%s\\config.json", dir);
    free(dir);
    return r;
}

/* ---- JSON load ---- */
static int json_str_list(const JsonVal *v, StrList *out, char *detail, size_t dlen) {
    sl_init(out);
    if (!v || v->type == J_NULL) return 0;
    if (v->type != J_ARRAY) {
        set_err(detail, dlen, "json: cannot unmarshal into []string");
        return -1;
    }
    for (size_t i = 0; i < v->len; i++) {
        if (v->items[i]->type != J_STRING) {
            set_err(detail, dlen, "json: cannot unmarshal into string");
            return -1;
        }
        sl_push(out, v->items[i]->string);
    }
    return 0;
}

int load_user_config(const char *path, UserConfig *out, char *err, size_t errlen) {
    user_config_init(out);
    FILE *f = fopen(path, "rb");
    if (!f) {
        if (errno == ENOENT) {
            return 0; /* default config */
        }
        set_err(err, errlen, "read configuration: %s", strerror(errno));
        return -1;
    }
    StrBuf b; sb_init(&b);
    char chunk[8192];
    size_t n;
    while ((n = fread(chunk, 1, sizeof(chunk), f)) > 0) sb_putn(&b, chunk, n);
    bool read_err = ferror(f) != 0;
    fclose(f);
    if (read_err) {
        set_err(err, errlen, "read configuration: %s", "I/O error");
        sb_free(&b);
        return -1;
    }
    char *text = sb_finish(&b);
    const char *end = NULL;
    char jerr[1024];
    JsonVal *root = json_parse_one(text, &end, jerr, sizeof(jerr));
    if (!root) {
        set_err(err, errlen, "解析配置文件失败：%s", jerr);
        free(text);
        return -1;
    }
    const char *p = end;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p) {
        set_err(err, errlen, "配置文件必须只包含一个 JSON 对象");
        json_free(root);
        free(text);
        return -1;
    }
    UserConfig cfg;
    user_config_init(&cfg);
    free(cfg.socks5);
    cfg.socks5 = xstrdup("");
    bool legacy = false;
    int rc = 0;
    if (root->type == J_NULL) {
        /* Go: null into struct is a no-op */
    } else if (root->type != J_OBJECT) {
        set_err(err, errlen, "解析配置文件失败：json: cannot unmarshal into UserConfig");
        rc = -1;
    } else {
        static const char *allowed[] = {"apps", "socks5", "domains", "relay_port", "theme", "target_ips", "target_ports"};
        for (size_t i = 0; i < root->plen && rc == 0; i++) {
            bool known = false;
            for (size_t k = 0; k < sizeof(allowed) / sizeof(allowed[0]); k++)
                if (ascii_equal_fold(root->pairs[i].key, allowed[k])) known = true;
            if (!known) {
                set_err(err, errlen, "解析配置文件失败：json: unknown field \"%s\"", root->pairs[i].key);
                rc = -1;
            }
        }
        const JsonVal *v;
        char detail[512];
        if (rc == 0 && (v = json_obj_get_fold(root, "apps")) != NULL) {
            sl_free(&cfg.apps);
            if (json_str_list(v, &cfg.apps, detail, sizeof(detail)) != 0) {
                set_err(err, errlen, "解析配置文件失败：%s", detail);
                rc = -1;
            }
        }
        if (rc == 0 && (v = json_obj_get_fold(root, "socks5")) != NULL) {
            if (v->type == J_STRING) { free(cfg.socks5); cfg.socks5 = xstrdup(v->string); }
            else if (v->type != J_NULL) {
                set_err(err, errlen, "解析配置文件失败：json: cannot unmarshal into string");
                rc = -1;
            }
        }
        if (rc == 0 && (v = json_obj_get_fold(root, "domains")) != NULL) {
            sl_free(&cfg.domains);
            if (json_str_list(v, &cfg.domains, detail, sizeof(detail)) != 0) {
                set_err(err, errlen, "解析配置文件失败：%s", detail);
                rc = -1;
            }
        }
        if (rc == 0 && (v = json_obj_get_fold(root, "relay_port")) != NULL && v->type != J_NULL) {
            if (v->type != J_NUMBER) {
                set_err(err, errlen, "解析配置文件失败：json: cannot unmarshal into int");
                rc = -1;
            } else {
                const char *raw = v->string;
                const char *q = raw;
                if (*q == '-') q++;
                bool ok = *q != 0;
                for (; *q; q++) if (!isdigit((unsigned char)*q)) ok = false;
                if (!ok) {
                    set_err(err, errlen, "解析配置文件失败：json: cannot unmarshal number %s into int", raw);
                    rc = -1;
                } else {
                    cfg.relay_port = strtoll(raw, NULL, 10);
                }
            }
        }
        if (rc == 0 && (v = json_obj_get_fold(root, "theme")) != NULL) {
            if (v->type == J_STRING) {
                if (strcmp(v->string, "dark") == 0) cfg.dark_theme = true;
                else if (strcmp(v->string, "light") == 0) cfg.dark_theme = false;
                else { set_err(err, errlen, "解析配置文件失败：theme must be \"dark\" or \"light\""); rc = -1; }
            } else if (v->type != J_NULL) {
                set_err(err, errlen, "解析配置文件失败：json: cannot unmarshal into string");
                rc = -1;
            }
        }
        if (rc == 0) {
            const JsonVal *ips = json_obj_get_fold(root, "target_ips");
            const JsonVal *ports = json_obj_get_fold(root, "target_ports");
            StrList tmp1, tmp2;
            bool has1 = false, has2 = false;
            if (ips && ips->type != J_NULL) {
                if (json_str_list(ips, &tmp1, detail, sizeof(detail)) != 0) {
                    set_err(err, errlen, "解析配置文件失败：%s", detail);
                    rc = -1;
                } else { has1 = tmp1.len > 0; sl_free(&tmp1); }
            }
            if (rc == 0 && ports && ports->type != J_NULL) {
                if (json_str_list(ports, &tmp2, detail, sizeof(detail)) != 0) {
                    set_err(err, errlen, "解析配置文件失败：%s", detail);
                    rc = -1;
                } else { has2 = tmp2.len > 0; sl_free(&tmp2); }
            }
            legacy = has1 || has2;
        }
    }
    json_free(root);
    free(text);
    if (rc != 0) {
        user_config_free(&cfg);
        return -1;
    }
    cfg.legacy_filters_cleared = legacy;
    user_config_clean(&cfg);
    *out = cfg;
    return 0;
}

/* ---- JSON save (Go Encoder with indent "  ", HTML escaping, trailing \n) ---- */
static void json_write_string_array(StrBuf *b, const StrList *l, bool indent_multiline) {
    (void)indent_multiline;
    if (l->len == 0) {
        sb_puts(b, "[]");
        return;
    }
    sb_puts(b, "[\n");
    for (size_t i = 0; i < l->len; i++) {
        sb_puts(b, "    ");
        json_escape_into(b, l->items[i]);
        if (i + 1 < l->len) sb_putc(b, ',');
        sb_putc(b, '\n');
    }
    sb_puts(b, "  ]");
}

static bool ensure_parent_dir(const char *path, char *err, size_t errlen) {
    char *copy = xstrdup(path);
    char *slash = NULL;
    for (char *p = copy; *p; p++) if (*p == '\\' || *p == '/') slash = p;
    if (!slash) { free(copy); return true; }
    *slash = 0;
    if (!*copy) { free(copy); return true; }
    /* recursively create (Go MkdirAll) */
    WCHAR *w = utf8_to_wide(copy);
    /* SHCreateDirectoryEx equivalent via CreateDirectory chain */
    size_t len = wcslen(w);
    for (size_t i = 1; i <= len; i++) {
        if (w[i] == L'\\' || w[i] == L'/' || w[i] == 0) {
            WCHAR save = w[i];
            w[i] = 0;
            if (w[0]) CreateDirectoryW(w, NULL);
            w[i] = save;
        }
    }
    free(copy);
    free(w);
    (void)err; (void)errlen;
    return true;
}

int save_user_config(const char *path, const UserConfig *cfg_in, char *err, size_t errlen) {
    UserConfig cfg;
    user_config_copy(&cfg, cfg_in);
    user_config_clean(&cfg);
    if (!ensure_parent_dir(path, err, errlen)) {
        user_config_free(&cfg);
        return -1;
    }
    /* build JSON text */
    StrBuf b; sb_init(&b);
    sb_puts(&b, "{\n  \"apps\": ");
    json_write_string_array(&b, &cfg.apps, true);
    sb_puts(&b, ",\n  \"socks5\": ");
    json_escape_into(&b, cfg.socks5);
    if (cfg.domains.len > 0) {
        sb_puts(&b, ",\n  \"domains\": ");
        json_write_string_array(&b, &cfg.domains, true);
    }
    if (cfg.relay_port != 0) {
        sb_printf(&b, ",\n  \"relay_port\": %lld", cfg.relay_port);
    }
    if (cfg.dark_theme) {
        sb_puts(&b, ",\n  \"theme\": \"dark\"");
    }
    sb_puts(&b, "\n}\n");
    char *text = sb_finish(&b);
    user_config_free(&cfg);
    /* temp file in same directory: ".config-<random>.tmp" */
    char *dir = xstrdup(path);
    char *slash = NULL;
    for (char *p = dir; *p; p++) if (*p == '\\') slash = p;
    const char *dirpart = ".";
    char *tmp_path = NULL;
    if (slash) {
        *slash = 0;
        dirpart = dir;
    }
    for (int attempt = 0; attempt < 100; attempt++) {
        DWORD rnd = (DWORD)(GetTickCount64() & 0xFFFFFFFFu) ^ (DWORD)(GetCurrentProcessId() * 2654435761u) ^ (DWORD)rand();
        char *candidate = xasprintf("%s\\.config-%08lx.tmp", dirpart, (unsigned long)rnd);
        HANDLE hf = CreateFileA(candidate, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD written = 0;
            BOOL ok = WriteFile(hf, text, (DWORD)strlen(text), &written, NULL) && written == strlen(text);
            BOOL flushed = ok && FlushFileBuffers(hf);
            BOOL closed = CloseHandle(hf);
            if (ok && flushed && closed) {
                tmp_path = candidate;
                break;
            }
            DeleteFileA(candidate);
            free(candidate);
            set_err(err, errlen, "encode configuration: %s", "write failed");
            free(text);
            free(dir);
            return -1;
        }
        free(candidate);
        if (GetLastError() != ERROR_FILE_EXISTS) {
            set_err_win32(err, errlen, "create temporary configuration: ", GetLastError());
            free(text);
            free(dir);
            return -1;
        }
    }
    free(dir);
    if (!tmp_path) {
        set_err(err, errlen, "create temporary configuration: too many collisions");
        free(text);
        return -1;
    }
    /* wide path for MoveFileEx (source + dest) */
    WCHAR *src_w = utf8_to_wide(tmp_path);
    WCHAR *dst_w = utf8_to_wide(path);
    BOOL ok = MoveFileExW(src_w, dst_w, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH);
    free(src_w);
    free(dst_w);
    free(tmp_path);
    free(text);
    if (!ok) {
        set_err_win32(err, errlen, "replace configuration: ", GetLastError());
        return -1;
    }
    return 0;
}

/* ---- engine config validation (divert.New dry-run, no driver opened) ---- */
static int build_engine(UserConfig *clean, DivertConfig *engine, bool for_handler,
                          char *err, size_t errlen) {
    /* validateUserConfig already applied by callers via engine_config wrapper */
    divert_config_init(engine);
    sl_copy_into(&engine->apps, &clean->apps);
    engine->socks5 = xstrdup(for_handler ? "" : clean->socks5);
    engine->relay_port = (uint16_t)(clean->relay_port >= 0 && clean->relay_port <= 65535 ? clean->relay_port : 0);
    engine->connect_timeout_seconds = 0;
    engine->max_connections = 0;
    /* Go buildEngineConfig validates with divert.New(engine, {}) (no handler,
     * socks5 present) then handlerEngineConfig clears SOCKS5. Replicate that
     * validation here via divert_new dry-run with the *original* socks5. */
    DivertConfig probe;
    divert_config_copy(&probe, engine);
    if (!for_handler) {
        /* probe == engine */
    } else {
        free(probe.socks5);
        probe.socks5 = xstrdup(clean->socks5);
    }
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    DivertProxy *px = divert_new(&probe, &opts, err, errlen);
    divert_config_free(&probe);
    if (!px) {
        divert_config_free(engine);
        return -1;
    }
    divert_free(px);
    return 0;
}

int engine_config(const UserConfig *in, UserConfig *out_clean, DivertConfig *out_engine, char *err, size_t errlen) {
    UserConfig clean;
    user_config_copy(&clean, in);
    if (validate_user_config(&clean, err, errlen) != 0) {
        user_config_free(&clean);
        return -1;
    }
    if (build_engine(&clean, out_engine, false, err, errlen) != 0) {
        user_config_free(&clean);
        return -1;
    }
    *out_clean = clean;
    return 0;
}

int handler_engine_config(const UserConfig *in, UserConfig *out_clean, DivertConfig *out_engine, char *err, size_t errlen) {
    /* engineConfig first (validates SOCKS5 too), then clear SOCKS5 */
    if (engine_config(in, out_clean, out_engine, err, errlen) != 0) return -1;
    free(out_engine->socks5);
    out_engine->socks5 = xstrdup("");
    return 0;
}
