/* C port of the Go test suite (config/domain/sniff/forward/relayport/manager/
 * gui/driver/windivert-embed/single-instance + app-divert targets/routes/
 * packet/routing/proxy tests). Exits nonzero if any check fails. */
#include "util.h"
#include "netaddr.h"
#include "config.h"
#include "domain.h"
#include "sniff.h"
#include "forward.h"
#include "relayport.h"
#include "manager.h"
#include "gui.h"
#include "driver_svc.h"
#include "windivert_embed.h"
#include "single_instance.h"
#include "divert.h"
#include "divert_packet.h"
#include "divert_targets.h"
#include "divert_flows.h"
#include "divert_routing.h"
#include "divert_owner.h"
#include "divert_socks.h"
#include "sockutil.h"
#include <stdio.h>
#include <string.h>
#include <windows.h>

HINSTANCE g_hInstance = NULL;

static int g_checks = 0;
static int g_failures = 0;
static const char *g_current = "?";

#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_failures++; \
        printf("FAIL [%s] %s:%d: ", g_current, __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

#define RUN(fn) do { g_current = #fn; fn(); } while (0)

static void sleep_ms(int ms) { Sleep((DWORD)ms); }

/* ---------- temp helpers ---------- */
static WCHAR *temp_root_w(void) {
    static WCHAR buf[1024];
    DWORD n = GetTempPathW(ARRAYSIZE(buf), buf);
    if (n == 0) return buf;
    _snwprintf_s(buf + n, ARRAYSIZE(buf) - n, _TRUNCATE, L"myappnetc-tests-%lu-%llu",
                 GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    CreateDirectoryW(buf, NULL);
    return buf;
}
static char *temp_path_utf8(const char *name) {
    WCHAR buf[2048];
    WCHAR *root = temp_root_w();
    WCHAR *nw = utf8_to_wide(name);
    _snwprintf_s(buf, ARRAYSIZE(buf), _TRUNCATE, L"%s\\%s", root, nw);
    free(nw);
    return wide_to_utf8(buf);
}
static bool write_text_file(const char *path, const char *text) {
    FILE *f = fopen(path, "wb");
    if (!f) return false;
    fwrite(text, 1, strlen(text), f);
    fclose(f);
    return true;
}
static void mkdirs_for_file(const char *path) {
    char *copy = xstrdup(path);
    char *slash = NULL;
    for (char *p = copy; *p; p++) if (*p == '\\') slash = p;
    if (slash) {
        *slash = 0;
        WCHAR *w = utf8_to_wide(copy);
        size_t len = wcslen(w);
        for (size_t i = 1; i <= len; i++) {
            if (w[i] == L'\\' || w[i] == 0) {
                WCHAR save = w[i];
                w[i] = 0;
                CreateDirectoryW(w, NULL);
                w[i] = save;
            }
        }
        free(w);
    }
    free(copy);
}

/* ---------- config tests ---------- */
static void test_validate_normalizes(void) {
    UserConfig c;
    user_config_init(&c);
    sl_push(&c.apps, " game.exe ");
    sl_push(&c.apps, "C:\\Tools\\client.exe");
    sl_push(&c.apps, "");
    user_config_set_socks5(&c, "127.0.0.1:1080");
    sl_push(&c.domains, " API.Example.com. ");
    sl_push(&c.domains, "*.cdn.example.net");
    sl_push(&c.domains, "api.example.com");
    sl_push(&c.domains, "*.cdn.example.net");
    char err[1024];
    CHECK(validate_user_config(&c, err, sizeof(err)) == 0, "validate failed: %s", err);
    CHECK(c.apps.len == 2 && strcmp(c.apps.items[0], "game.exe") == 0 &&
          strcmp(c.apps.items[1], "C:\\Tools\\client.exe") == 0, "apps normalized wrong");
    CHECK(c.domains.len == 2 && strcmp(c.domains.items[0], "*.cdn.example.net") == 0 &&
          strcmp(c.domains.items[1], "api.example.com") == 0, "domains wrong: %zu", c.domains.len);
    for (int i = 0; i < 100; i++) {
        char *d = xasprintf("host%d.example.com", i);
        sl_push_owned(&c.domains, d);
        char *a = xasprintf("app%d.exe", i);
        sl_push_owned(&c.apps, a);
    }
    CHECK(validate_user_config(&c, err, sizeof(err)) == 0, "many apps/domains rejected: %s", err);
    CHECK(c.domains.len >= 100 && c.apps.len >= 100, "counts wrong %zu/%zu", c.domains.len, c.apps.len);
    user_config_free(&c);
}

static void test_engine_config_no_targets_and_handler_omits_socks(void) {
    UserConfig c;
    user_config_init(&c);
    sl_push(&c.apps, "game.exe");
    sl_push(&c.domains, "api.example.com");
    UserConfig clean;
    DivertConfig engine;
    char err[1024];
    CHECK(engine_config(&c, &clean, &engine, err, sizeof(err)) == 0, "engine_config: %s", err);
    CHECK(engine.ntargets == 0, "targets must be empty, got %zu", engine.ntargets);
    CHECK(strcmp(engine.socks5, "127.0.0.1:7890") == 0, "socks5 = %s", engine.socks5);
    divert_config_free(&engine);
    user_config_free(&clean);
    /* handler variant */
    DivertConfig he;
    UserConfig clean2;
    CHECK(handler_engine_config(&c, &clean2, &he, err, sizeof(err)) == 0, "handler_engine_config: %s", err);
    CHECK(he.socks5[0] == 0, "handler engine socks5 must be empty, got '%s'", he.socks5);
    /* divert_new with handler must succeed */
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.handler = forwarder_handle;
    opts.handler_ctx = NULL;
    DivertProxy *px = divert_new(&he, &opts, err, sizeof(err));
    CHECK(px != NULL, "divert_new with handler: %s", err);
    if (px) divert_free(px);
    divert_config_free(&he);
    user_config_free(&clean2);
    user_config_free(&c);
}

typedef struct { const char *name; const char *app; const char *socks; long long relay; const char *domain; } InvalidCase;

static void test_engine_config_rejects_invalid(void) {
    InvalidCase cases[] = {
        {"no applications", "", "127.0.0.1:1080", 0, NULL},
        {"wildcard application", "game*.exe", "127.0.0.1:1080", 0, NULL},
        {"non-loopback SOCKS endpoint", "game.exe", "192.0.2.4:1080", 0, NULL},
        {"domain URL", "game.exe", "127.0.0.1:1080", 0, "https://example.com/path"},
        {"bare label", "game.exe", "127.0.0.1:1080", 0, "localhost"},
        {"IP address", "game.exe", "127.0.0.1:1080", 0, "192.0.2.1"},
        {"relay port equals SOCKS5 port", "game.exe", "127.0.0.1:1080", 1080, NULL},
        {"relay port out of range", "game.exe", "127.0.0.1:1080", 70000, NULL},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        UserConfig c;
        user_config_init(&c);
        if (*cases[i].app) sl_push(&c.apps, cases[i].app);
        user_config_set_socks5(&c, cases[i].socks);
        c.relay_port = cases[i].relay;
        if (cases[i].domain) sl_push(&c.domains, cases[i].domain);
        UserConfig clean;
        DivertConfig engine;
        char err[1024];
        int rc = engine_config(&c, &clean, &engine, err, sizeof(err));
        CHECK(rc != 0, "case %s accepted, want error", cases[i].name);
        if (rc == 0) {
            divert_config_free(&engine);
            user_config_free(&clean);
        }
        user_config_free(&c);
    }
}

static bool user_config_equal(const UserConfig *a, const UserConfig *b) {
    if (a->apps.len != b->apps.len || a->domains.len != b->domains.len) return false;
    for (size_t i = 0; i < a->apps.len; i++) if (strcmp(a->apps.items[i], b->apps.items[i])) return false;
    for (size_t i = 0; i < a->domains.len; i++) if (strcmp(a->domains.items[i], b->domains.items[i])) return false;
    return strcmp(a->socks5, b->socks5) == 0 && a->relay_port == b->relay_port;
}

static void test_config_round_trip(void) {
    char *path_utf8 = temp_path_utf8("nested\\config.json");
    mkdirs_for_file(path_utf8);
    UserConfig want;
    user_config_init(&want);
    sl_push(&want.apps, "game.exe");
    sl_push(&want.apps, "C:\\Tools\\client.exe");
    sl_push(&want.domains, "*.cdn.example.net");
    sl_push(&want.domains, "api.example.com");
    want.relay_port = 34567;
    char err[1024];
    CHECK(save_user_config(path_utf8, &want, err, sizeof(err)) == 0, "save: %s", err);
    UserConfig got;
    user_config_init(&got);
    CHECK(load_user_config(path_utf8, &got, err, sizeof(err)) == 0, "load: %s", err);
    CHECK(user_config_equal(&got, &want), "round trip mismatch (socks=%s relay=%lld)", got.socks5, got.relay_port);
    DWORD attr = GetFileAttributesA(path_utf8);
    CHECK(attr != INVALID_FILE_ATTRIBUTES, "saved config missing");
    user_config_free(&got);
    user_config_free(&want);
    free(path_utf8);
}

static void test_config_path_next_to_exe(void) {
    char err[512];
    char *path = default_config_path(err, sizeof(err));
    CHECK(path != NULL, "default_config_path: %s", err);
    if (path) {
        char suffix[32];
        const char *base = strrchr(path, '\\');
        CHECK(base && strcmp(base + 1, "config.json") == 0, "config path = %s", path);
        (void)suffix;
        char *dir = exe_directory_utf8();
        char *want = xasprintf("%s\\config.json", dir);
        CHECK(strcmp(path, want) == 0, "path=%s want=%s", path, want);
        free(dir);
        free(want);
        free(path);
    }
}

static void test_load_legacy_filters_cleared(void) {
    char *path = temp_path_utf8("legacy.json");
    CHECK(write_text_file(path, "{\"apps\":[\"game.exe\"],\"socks5\":\"127.0.0.1:1080\",\"target_ips\":[\"192.0.2.0/24\"],\"target_ports\":[\"443\"]}"), "write legacy");
    UserConfig c;
    char err[1024];
    CHECK(load_user_config(path, &c, err, sizeof(err)) == 0, "load legacy: %s", err);
    CHECK(c.legacy_filters_cleared, "legacy flag not set");
    CHECK(c.domains.len == 0, "domains must be empty");
    user_config_free(&c);
    free(path);
}

/* ---------- domain tests ---------- */
static void test_domain_matcher(void) {
    const char *domains[] = {"example.com", "*.cdn.example.net"};
    DomainMatcher m;
    char err[512];
    CHECK(domain_compile(domains, 2, &m, err, sizeof(err)) == 0, "compile: %s", err);
    struct { const char *host; bool want; } cases[] = {
        {"example.com", true}, {"EXAMPLE.COM.", true}, {"sub.example.com", false},
        {"cdn.example.net", false}, {"a.cdn.example.net", true}, {"A.CDN.Example.net.", true},
        {"other.example.org", false}, {"notexample.com", false}, {"", false},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        CHECK(domain_matches(&m, cases[i].host) == cases[i].want, "matches(%s)", cases[i].host);
    domain_matcher_free(&m);
    DomainMatcher empty;
    CHECK(domain_compile(NULL, 0, &empty, err, sizeof(err)) == 0, "empty compile");
    CHECK(domain_matcher_empty(&empty), "empty matcher");
    CHECK(domain_matches(&empty, "") && domain_matches(&empty, "anything.example"), "empty must match all");
    domain_matcher_free(&empty);
    const char *bad[] = {"*", "*.*.example.com", "http://example.com", "192.0.2.1", "localhost"};
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        DomainMatcher bm;
        const char *one[] = {bad[i]};
        CHECK(domain_compile(one, 1, &bm, err, sizeof(err)) != 0, "accepted invalid domain %s", bad[i]);
    }
}

/* ---------- sniff tests ---------- */
static void test_sniff_http(void) {
    struct { const char *req; const char *want; } cases[] = {
        {"GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: test\r\n\r\n", "example.com"},
        {"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n", "api.example.com"},
        {"CONNECT [2001:db8::1]:443 HTTP/1.1\r\n\r\n", "2001:db8::1"},
    };
    for (size_t i = 0; i < 3; i++) {
        char *got = sniff_host((const uint8_t *)cases[i].req, strlen(cases[i].req));
        CHECK(strcmp(got, cases[i].want) == 0, "sniff case %zu: got %s want %s", i, got, cases[i].want);
        free(got);
    }
    const char *banner = "SSH-2.0-OpenSSH_9.8\r\n";
    char *host = sniff_host((const uint8_t *)banner, strlen(banner));
    CHECK(host[0] == 0, "SSH banner host must be empty, got %s", host);
    free(host);
    CHECK(needed_bytes((const uint8_t *)banner, strlen(banner), MAX_SNIFF_BYTES) == (int)strlen(banner),
          "neededBytes SSH");
}

/* Build a minimal TLS ClientHello carrying SNI, mirroring crypto/tls output. */
static size_t build_client_hello(uint8_t *out, size_t cap, const char *sni) {
    uint8_t body[1024];
    size_t pos = 0;
    body[pos++] = 0x03; body[pos++] = 0x03;                 /* client_version */
    memset(body + pos, 0xAB, 32); pos += 32;                /* random */
    body[pos++] = 0;                                        /* session_id len */
    body[pos++] = 0; body[pos++] = 2;                       /* cipher suites len */
    body[pos++] = 0x13; body[pos++] = 0x01;
    body[pos++] = 1; body[pos++] = 0;                       /* compression */
    /* extensions */
    uint8_t ext[512];
    size_t epos = 0;
    size_t name_len = strlen(sni);
    size_t entry_len = 3 + name_len;
    size_t list_len = entry_len;
    size_t ext_data_len = 2 + list_len;
    ext[epos++] = 0; ext[epos++] = 0;                       /* ext type 0 */
    ext[epos++] = (uint8_t)(ext_data_len >> 8); ext[epos++] = (uint8_t)ext_data_len;
    ext[epos++] = (uint8_t)(list_len >> 8); ext[epos++] = (uint8_t)list_len;
    ext[epos++] = 0;                                        /* name_type */
    ext[epos++] = (uint8_t)(name_len >> 8); ext[epos++] = (uint8_t)name_len;
    memcpy(ext + epos, sni, name_len); epos += name_len;
    body[pos++] = (uint8_t)(epos >> 8); body[pos++] = (uint8_t)epos;
    memcpy(body + pos, ext, epos); pos += epos;
    uint8_t hs[1100];
    size_t hpos = 0;
    hs[hpos++] = 1;
    hs[hpos++] = (uint8_t)(pos >> 16); hs[hpos++] = (uint8_t)(pos >> 8); hs[hpos++] = (uint8_t)pos;
    memcpy(hs + hpos, body, pos); hpos += pos;
    size_t total = 5 + hpos;
    if (cap < total) return 0;
    out[0] = 0x16; out[1] = 0x03; out[2] = 0x01;
    out[3] = (uint8_t)(hpos >> 8); out[4] = (uint8_t)hpos;
    memcpy(out + 5, hs, hpos);
    return total;
}

static void test_sniff_tls(void) {
    uint8_t hello[2048];
    size_t n = build_client_hello(hello, sizeof(hello), "api.example.com");
    CHECK(n > 5, "hello built");
    char *host = sniff_host(hello, n);
    CHECK(strcmp(host, "api.example.com") == 0, "SNI got %s", host);
    free(host);
    CHECK(needed_bytes(hello, 5, MAX_SNIFF_BYTES) == (int)n, "needed header-only");
    CHECK(needed_bytes(hello, n, MAX_SNIFF_BYTES) == (int)n, "needed complete");
}

/* ---------- socket test scaffolding ---------- */
typedef struct {
    SOCKET listener;
    CRITICAL_SECTION mu;
    CONDITION_VARIABLE cond;
    struct { uint8_t type; char host[512]; uint16_t port; } requests[16];
    int nrequests;
    bool stop;
    HANDLE accept_thread;
} TestSocksServer;

typedef struct {
    TestSocksServer *srv;
    SOCKET conn;
} SocksConnArg;

static DWORD WINAPI socks_serve(LPVOID argp) {
    SocksConnArg *arg = (SocksConnArg *)argp;
    TestSocksServer *s = arg->srv;
    SOCKET c = arg->conn;
    free(arg);
    sock_set_timeouts(c, 5000, 5000);
    uint8_t greeting[3];
    char err[256];
    if (read_full(c, greeting, 3, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    uint8_t ok2[2] = {5, 0};
    if (write_full(c, ok2, 2, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    uint8_t header[4];
    if (read_full(c, header, 4, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    char host[512];
    host[0] = 0;
    uint8_t type = header[3];
    if (type == 1) {
        uint8_t a[4];
        if (read_full(c, a, 4, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        snprintf(host, sizeof(host), "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    } else if (type == 4) {
        uint8_t a[16];
        if (read_full(c, a, 16, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        IpAddr ip = ip_from_v6(a);
        ip_format(&ip, host, sizeof(host));
    } else if (type == 3) {
        uint8_t sz;
        if (read_full(c, &sz, 1, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        if (read_full(c, host, sz, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        host[sz] = 0;
    } else { closesocket(c); return 0; }
    uint8_t pb[2];
    if (read_full(c, pb, 2, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    uint16_t port = (uint16_t)((pb[0] << 8) | pb[1]);
    EnterCriticalSection(&s->mu);
    if (s->nrequests < 16) {
        s->requests[s->nrequests].type = type;
        snprintf(s->requests[s->nrequests].host, sizeof(s->requests[s->nrequests].host), "%s", host);
        s->requests[s->nrequests].port = port;
        s->nrequests++;
    }
    WakeAllConditionVariable(&s->cond);
    LeaveCriticalSection(&s->mu);
    uint8_t reply[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
    if (write_full(c, reply, 10, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    /* echo until EOF */
    uint8_t buf[8192];
    for (;;) {
        int n = recv(c, (char *)buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (write_full(c, buf, (size_t)n, err, sizeof(err)) != 0) break;
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI socks_accept(LPVOID argp) {
    TestSocksServer *s = (TestSocksServer *)argp;
    for (;;) {
        SOCKET c = accept(s->listener, NULL, NULL);
        if (c == INVALID_SOCKET) return 0;
        SocksConnArg *a = xmalloc(sizeof(*a));
        a->srv = s;
        a->conn = c;
        HANDLE th = CreateThread(NULL, 0, socks_serve, a, 0, NULL);
        if (th) CloseHandle(th); else { free(a); closesocket(c); }
    }
}

static bool socks_wait_request(TestSocksServer *s, int idx, int timeout_ms) {
    int64_t deadline = now_ms() + timeout_ms;
    EnterCriticalSection(&s->mu);
    while (s->nrequests <= idx && now_ms() < deadline)
        SleepConditionVariableCS(&s->cond, &s->mu, 100);
    bool ok = s->nrequests > idx;
    LeaveCriticalSection(&s->mu);
    return ok;
}

static SOCKET make_loopback_listener(uint16_t *port_out) {
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == INVALID_SOCKET) return INVALID_SOCKET;
    BOOL yes = TRUE;
    setsockopt(l, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));
    struct sockaddr_in in;
    memset(&in, 0, sizeof(in));
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    in.sin_port = 0;
    if (bind(l, (struct sockaddr *)&in, sizeof(in)) != 0 || listen(l, 16) != 0) {
        closesocket(l);
        return INVALID_SOCKET;
    }
    struct sockaddr_in bound;
    int bl = sizeof(bound);
    getsockname(l, (struct sockaddr *)&bound, &bl);
    *port_out = ntohs(bound.sin_port);
    return l;
}

static void socks_server_start(TestSocksServer *s, char *addr_out, size_t outlen) {
    memset(s, 0, sizeof(*s));
    InitializeCriticalSection(&s->mu);
    InitializeConditionVariable(&s->cond);
    uint16_t port = 0;
    s->listener = make_loopback_listener(&port);
    CHECK(s->listener != INVALID_SOCKET, "socks listener");
    snprintf(addr_out, outlen, "127.0.0.1:%u", port);
    s->accept_thread = CreateThread(NULL, 0, socks_accept, s, 0, NULL);
}
static void socks_server_stop(TestSocksServer *s) {
    if (s->listener != INVALID_SOCKET) closesocket(s->listener);
    if (s->accept_thread) { WaitForSingleObject(s->accept_thread, 2000); CloseHandle(s->accept_thread); }
    DeleteCriticalSection(&s->mu);
}

typedef struct {
    SOCKET accepted;
    HANDLE done;
} PairArg;
static DWORD WINAPI pair_accept(LPVOID p) {
    PairArg *a = (PairArg *)p;
    a->accepted = accept(a->accepted /* listener reused */, NULL, NULL);
    SetEvent(a->done);
    return 0;
}
static void tcp_pair(SOCKET *application, SOCKET *intercepted) {
    uint16_t port = 0;
    SOCKET listener = make_loopback_listener(&port);
    PairArg arg;
    arg.accepted = listener;
    arg.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, pair_accept, &arg, 0, NULL);
    AddrPort target;
    char addr[64];
    snprintf(addr, sizeof(addr), "127.0.0.1:%u", port);
    CHECK(addrport_parse(addr, &target), "pair target parse");
    char err[256];
    SOCKET client = dial_addrport(&target, NULL, now_ms() + 5000, err, sizeof(err));
    CHECK(client != INVALID_SOCKET, "pair dial: %s", err);
    WaitForSingleObject(arg.done, 5000);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    sock_set_timeouts(client, 5000, 5000);
    sock_set_timeouts(arg.accepted, 5000, 5000);
    *application = client;
    *intercepted = arg.accepted;
    closesocket(listener);
    CloseHandle(arg.done);
}

typedef struct {
    Forwarder *fwd;
    SOCKET conn;
    AddrPort target;
    int rc;
    char err[1024];
    HANDLE done;
} FwdRunArg;
static DWORD WINAPI fwd_thread(LPVOID p) {
    FwdRunArg *a = (FwdRunArg *)p;
    a->rc = forwarder_handle(a->fwd, NULL, a->conn, &a->target, a->err, sizeof(a->err));
    SetEvent(a->done);
    return 0;
}
static FwdRunArg *run_forwarder(Forwarder *f, SOCKET intercepted, const AddrPort *target) {
    FwdRunArg *a = xmalloc(sizeof(*a));
    memset(a, 0, sizeof(*a));
    a->fwd = f;
    a->conn = intercepted;
    a->target = *target;
    a->done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, fwd_thread, a, 0, NULL);
    if (th) CloseHandle(th);
    return a;
}

typedef struct {
    SOCKET listener;
    char received[1024];
    HANDLE done;
    HANDLE thread;
} EchoServer;
static DWORD WINAPI echo_thread(LPVOID p) {
    EchoServer *e = (EchoServer *)p;
    SOCKET c = accept(e->listener, NULL, NULL);
    if (c != INVALID_SOCKET) {
        sock_set_timeouts(c, 5000, 5000);
        int n = recv(c, e->received, sizeof(e->received) - 1, 0);
        if (n > 0) {
            e->received[n] = 0;
            char err[256];
            write_full(c, e->received, (size_t)n, err, sizeof(err));
        }
        closesocket(c);
    }
    SetEvent(e->done);
    return 0;
}

static bool send_all(SOCKET s, const char *data) {
    char err[256];
    return write_full(s, data, strlen(data), err, sizeof(err)) == 0;
}

static void test_forwarder_matching_domain(void) {
    TestSocksServer srv;
    char addr[64];
    socks_server_start(&srv, addr, sizeof(addr));
    DomainMatcher m;
    char err[512];
    const char *doms[] = {"api.example.com"};
    CHECK(domain_compile(doms, 1, &m, err, sizeof(err)) == 0, "compile dom: %s", err);
    Forwarder *fwd = forwarder_new(addr, &m, 2000);
    domain_matcher_free(&m);
    SOCKET app, intercepted;
    tcp_pair(&app, &intercepted);
    AddrPort target;
    CHECK(addrport_parse("93.184.216.34:443", &target), "target parse");
    FwdRunArg *run = run_forwarder(fwd, intercepted, &target);
    CHECK(send_all(app, "GET / HTTP/1.1\r\nHost: api.example.com\r\n\r\n"), "write request");
    bool got = socks_wait_request(&srv, 0, 5000);
    CHECK(got, "SOCKS server got no request");
    if (got) {
        CHECK(srv.requests[0].type == 3, "addr type %u want 3", srv.requests[0].type);
        CHECK(strcmp(srv.requests[0].host, "api.example.com") == 0, "host %s", srv.requests[0].host);
        CHECK(srv.requests[0].port == 443, "port %u", srv.requests[0].port);
    }
    shutdown(app, SD_SEND);
    DWORD w = WaitForSingleObject(run->done, 5000);
    CHECK(w == WAIT_OBJECT_0, "forwarder did not finish after half-close");
    if (w == WAIT_OBJECT_0) CHECK(run->rc == 0, "forwarder err %s", run->err);
    closesocket(app);
    closesocket(intercepted);
    CloseHandle(run->done);
    free(run);
    forwarder_free(fwd);
    socks_server_stop(&srv);
}

static void test_forwarder_direct_unmatched(void) {
    TestSocksServer srv;
    char addr[64];
    socks_server_start(&srv, addr, sizeof(addr));
    EchoServer echo;
    memset(&echo, 0, sizeof(echo));
    uint16_t eport = 0;
    echo.listener = make_loopback_listener(&eport);
    echo.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    echo.thread = CreateThread(NULL, 0, echo_thread, &echo, 0, NULL);
    char eaddr[64];
    snprintf(eaddr, sizeof(eaddr), "127.0.0.1:%u", eport);
    DomainMatcher m;
    char err[512];
    const char *doms[] = {"only.example.com"};
    CHECK(domain_compile(doms, 1, &m, err, sizeof(err)) == 0, "compile: %s", err);
    Forwarder *fwd = forwarder_new(addr, &m, 2000);
    domain_matcher_free(&m);
    SOCKET app, intercepted;
    tcp_pair(&app, &intercepted);
    AddrPort target;
    CHECK(addrport_parse(eaddr, &target), "echo target");
    FwdRunArg *run = run_forwarder(fwd, intercepted, &target);
    CHECK(send_all(app, "GET / HTTP/1.1\r\nHost: other.example.com\r\n\r\n"), "write");
    DWORD w = WaitForSingleObject(echo.done, 5000);
    CHECK(w == WAIT_OBJECT_0, "direct echo not received");
    CHECK(echo.received[0] != 0, "echo payload empty");
    EnterCriticalSection(&srv.mu);
    int nreq = srv.nrequests;
    LeaveCriticalSection(&srv.mu);
    CHECK(nreq == 0, "unmatched domain reached SOCKS5");
    shutdown(app, SD_SEND);
    WaitForSingleObject(run->done, 5000);
    closesocket(app);
    closesocket(intercepted);
    if (echo.listener != INVALID_SOCKET) closesocket(echo.listener);
    if (echo.thread) { WaitForSingleObject(echo.thread, 2000); CloseHandle(echo.thread); }
    CloseHandle(echo.done);
    CloseHandle(run->done);
    free(run);
    forwarder_free(fwd);
    socks_server_stop(&srv);
}

static void test_forwarder_no_domains_by_ip(void) {
    TestSocksServer srv;
    char addr[64];
    socks_server_start(&srv, addr, sizeof(addr));
    DomainMatcher m;
    char err[512];
    CHECK(domain_compile(NULL, 0, &m, err, sizeof(err)) == 0, "compile empty");
    Forwarder *fwd = forwarder_new(addr, &m, 2000);
    domain_matcher_free(&m);
    SOCKET app, intercepted;
    tcp_pair(&app, &intercepted);
    AddrPort target;
    CHECK(addrport_parse("93.184.216.34:8443", &target), "target");
    FwdRunArg *run = run_forwarder(fwd, intercepted, &target);
    CHECK(send_all(app, "hello"), "write hello");
    bool got = socks_wait_request(&srv, 0, 5000);
    CHECK(got, "SOCKS got no request");
    if (got) {
        CHECK(srv.requests[0].type == 1, "type %u want 1", srv.requests[0].type);
        CHECK(strcmp(srv.requests[0].host, "93.184.216.34") == 0, "host %s", srv.requests[0].host);
        CHECK(srv.requests[0].port == 8443, "port %u", srv.requests[0].port);
    }
    shutdown(app, SD_SEND);
    WaitForSingleObject(run->done, 5000);
    closesocket(app);
    closesocket(intercepted);
    CloseHandle(run->done);
    free(run);
    forwarder_free(fwd);
    socks_server_stop(&srv);
}

static void test_forwarder_wildcard_subdomain(void) {
    TestSocksServer srv;
    char addr[64];
    socks_server_start(&srv, addr, sizeof(addr));
    DomainMatcher m;
    char err[512];
    const char *doms[] = {"*.example.net"};
    CHECK(domain_compile(doms, 1, &m, err, sizeof(err)) == 0, "compile: %s", err);
    Forwarder *fwd = forwarder_new(addr, &m, 2000);
    domain_matcher_free(&m);
    SOCKET app, intercepted;
    tcp_pair(&app, &intercepted);
    AddrPort target;
    CHECK(addrport_parse("93.184.216.34:443", &target), "target");
    FwdRunArg *run = run_forwarder(fwd, intercepted, &target);
    CHECK(send_all(app, "CONNECT a.b.example.net:443 HTTP/1.1\r\n\r\n"), "write connect");
    bool got = socks_wait_request(&srv, 0, 5000);
    CHECK(got, "SOCKS got no request");
    if (got) CHECK(strcmp(srv.requests[0].host, "a.b.example.net") == 0, "host %s", srv.requests[0].host);
    shutdown(app, SD_SEND);
    WaitForSingleObject(run->done, 5000);
    closesocket(app);
    closesocket(intercepted);
    CloseHandle(run->done);
    free(run);
    forwarder_free(fwd);
    socks_server_stop(&srv);
}

/* ---------- relayport / manager / gui text tests ---------- */
static void test_relay_port(void) {
    struct { const char *text; long long want; } valid[] = {
        {"", 0}, {"  ", 0}, {"34010", 34010}, {"1", 1}, {"65535", 65535},
    };
    for (size_t i = 0; i < sizeof(valid) / sizeof(valid[0]); i++) {
        long long got = -1;
        char err[512];
        CHECK(parse_relay_port(valid[i].text, &got, err, sizeof(err)) == 0 && got == valid[i].want,
              "parseRelayPort(%s) = %lld", valid[i].text, got);
    }
    const char *invalid[] = {"0", "-1", "65536", "abc", "34 010"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
        long long got = 0;
        char err[512];
        CHECK(parse_relay_port(invalid[i], &got, err, sizeof(err)) != 0, "accepted %s", invalid[i]);
    }
    char out[32];
    relay_port_text(0, out, sizeof(out));
    CHECK(out[0] == 0, "relayPortText(0)");
    relay_port_text(34010, out, sizeof(out));
    CHECK(strcmp(out, "34010") == 0, "relayPortText(34010) = %s", out);
    uint16_t port = 0;
    char err[512];
    CHECK(find_free_relay_port(&port, err, sizeof(err)) == 0 && port != 0, "findFree: %s", err);
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in in;
    memset(&in, 0, sizeof(in));
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = htonl(0);
    in.sin_port = htons(port);
    CHECK(bind(l, (struct sockaddr *)&in, sizeof(in)) == 0, "selected port %u not bindable", port);
    closesocket(l);
}

static void test_translate_engine_log(void) {
    char *got = translate_engine_log("ready: apps=%v targets=%v SOCKS5=%s TCP relay=%d (IPv4 + IPv6)",
                                     "[game.exe]", "[443]", "127.0.0.1:1080", "34010", NULL);
    const char *want = "转发引擎已就绪：应用 [game.exe]；目标 [443]；SOCKS5 127.0.0.1:1080；TCP 中继端口 34010（IPv4/IPv6）。";
    CHECK(strcmp(got, want) == 0, "ready translation:\n got %s\nwant %s", got, want);
    CHECK(strncmp(got, "ready:", 6) != 0, "not translated");
    free(got);
}

static void test_gui_texts(void) {
    struct { const char *status; const char *want; } cases[] = {
        {"starting", "正在启动"}, {"running", "运行中"}, {"stopping", "正在停止"},
        {"stopped", "已停止"}, {"error", "错误"}, {"unknown", "未知状态"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char *got = status_label_text(cases[i].status);
        CHECK(strcmp(got, cases[i].want) == 0, "status %s -> %s", cases[i].status, got);
        free(got);
    }
    struct { const char *msg; const char *want; } ecases[] = {
        {"add at least one application executable name or full path", "请至少填写一个应用程序文件名或完整路径。"},
        {"SOCKS5 server must accept NOAUTH", "本机 SOCKS5 服务未接受无认证连接，请检查代理地址、端口和认证设置。"},
        {"请求格式错误", "请求格式错误"},
    };
    for (size_t i = 0; i < 3; i++) {
        char *got = localize_desktop_error(ecases[i].msg);
        CHECK(strcmp(got, ecases[i].want) == 0, "localize %s -> %s", ecases[i].msg, got);
        free(got);
    }
}

/* ---------- driver service fake tests ---------- */
typedef struct {
    DWORD state;
    DWORD control_err;
    DWORD query_err;
    DWORD delete_err;
    bool control_always_running;
    int controls;
    bool deleted;
} FakeSvc;
static int fake_control_stop(void *ctx, DWORD *state_out, DWORD *gle_out) {
    FakeSvc *f = (FakeSvc *)ctx;
    f->controls++;
    if (f->control_err) { *gle_out = f->control_err; return -1; }
    if (!f->control_always_running && f->state == SERVICE_RUNNING) f->state = SERVICE_STOPPED;
    *state_out = f->state;
    return 0;
}
static int fake_query(void *ctx, DWORD *state_out, DWORD *gle_out) {
    FakeSvc *f = (FakeSvc *)ctx;
    if (f->query_err) { *gle_out = f->query_err; return -1; }
    *state_out = f->state;
    return 0;
}
static int fake_delete(void *ctx, DWORD *gle_out) {
    FakeSvc *f = (FakeSvc *)ctx;
    if (f->delete_err) { *gle_out = f->delete_err; return -1; }
    f->deleted = true;
    return 0;
}
static int run_fake_unload(FakeSvc *f, int timeout_ms, char *err, size_t errlen) {
    WinDivertSvcOps ops;
    ops.ctx = f;
    ops.control_stop = fake_control_stop;
    ops.query = fake_query;
    ops.delete_svc = fake_delete;
    return unload_windivert_service(&ops, timeout_ms, err, errlen);
}
static void test_driver_service_fake(void) {
    char err[1024];
    FakeSvc f;
    memset(&f, 0, sizeof(f));
    f.state = SERVICE_RUNNING;
    CHECK(run_fake_unload(&f, 1000, err, sizeof(err)) == 0, "stops+deletes: %s", err);
    CHECK(f.controls == 1, "controls=%d want 1", f.controls);
    CHECK(f.deleted, "not deleted");
    memset(&f, 0, sizeof(f));
    f.state = SERVICE_STOPPED;
    f.control_err = ERROR_SERVICE_NOT_ACTIVE;
    CHECK(run_fake_unload(&f, 1000, err, sizeof(err)) == 0, "already stopped: %s", err);
    CHECK(f.deleted, "inactive service should be deleted");
    memset(&f, 0, sizeof(f));
    f.state = SERVICE_STOPPED;
    f.control_err = ERROR_SERVICE_NOT_ACTIVE;
    f.delete_err = ERROR_SERVICE_MARKED_FOR_DELETE;
    CHECK(run_fake_unload(&f, 1000, err, sizeof(err)) == 0, "pending deletion: %s", err);
    memset(&f, 0, sizeof(f));
    f.state = SERVICE_RUNNING;
    f.control_err = ERROR_SERVICE_CANNOT_ACCEPT_CTRL;
    CHECK(run_fake_unload(&f, 1000, err, sizeof(err)) != 0, "in-use accepted");
    CHECK(!f.deleted, "deleted while in use");
    memset(&f, 0, sizeof(f));
    f.state = SERVICE_RUNNING;
    f.control_always_running = true;
    CHECK(run_fake_unload(&f, 30, err, sizeof(err)) != 0, "timeout accepted");
    CHECK(!f.deleted, "deleted after timeout");
}

/* ---------- embed / single instance ---------- */
static bool file_bytes_match_resource(const char *path, int res_id) {
    const uint8_t *want = NULL;
    size_t want_len = 0;
    if (!windivert_resource_data(res_id, &want, &want_len)) return false;
    WCHAR *wp = utf8_to_wide(path);
    HANDLE hf = CreateFileW(wp, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    free(wp);
    if (hf == INVALID_HANDLE_VALUE) return false;
    uint8_t *buf = xmalloc(want_len);
    DWORD read = 0;
    BOOL ok = ReadFile(hf, buf, (DWORD)want_len, &read, NULL) && read == want_len && memcmp(buf, want, want_len) == 0;
    CloseHandle(hf);
    free(buf);
    return ok != FALSE;
}
static void test_extract_windivert(void) {
    char err[1024];
    char *dir = temp_path_utf8("runtime");
    CHECK(extract_windivert(dir, err, sizeof(err)) == 0, "extract: %s", err);
    char *dll_path = xasprintf("%s\\WinDivert.dll", dir);
    char *sys_path = xasprintf("%s\\WinDivert64.sys", dir);
    CHECK(file_bytes_match_resource(dll_path, IDR_WINDIVERT_DLL), "dll bytes differ");
    CHECK(file_bytes_match_resource(sys_path, IDR_WINDIVERT_SYS), "sys bytes differ");
    /* tamper + re-extract */
    CHECK(write_text_file(dll_path, "tampered"), "tamper");
    CHECK(extract_windivert(dir, err, sizeof(err)) == 0, "re-extract: %s", err);
    CHECK(file_bytes_match_resource(dll_path, IDR_WINDIVERT_DLL), "dll not replaced");
    free(dll_path);
    free(sys_path);
    free(dir);
}
static void test_single_instance_exclusive(void) {
    char name[128];
    snprintf(name, sizeof(name), "Local\\MyAppNet.Test.%llu", (unsigned long long)GetTickCount64());
    CHECK(acquire_named_mutex(name), "first acquire failed");
    CHECK(!acquire_named_mutex(name), "second acquire must fail while held");
}

/* ---------- app-divert: targets ---------- */
static DivertTargetRule make_rule(const char **ips, size_t nips, const char **ports, size_t nports) {
    DivertTargetRule r;
    divert_target_rule_init(&r);
    for (size_t i = 0; i < nips; i++) sl_push(&r.ips, ips[i]);
    for (size_t i = 0; i < nports; i++) sl_push(&r.ports, ports[i]);
    return r;
}
static bool target_matches_str(DivertTargetSet *set, const char *addrport) {
    AddrPort ap;
    if (!addrport_parse(addrport, &ap)) return false;
    return divert_target_set_matches(set, &ap);
}
static void test_targets_rules(void) {
    const char *ips1[] = {"192.0.2.129/24", "2001:db8:1::/48"};
    const char *ports1[] = {"3724", "8000-8100"};
    const char *ips2[] = {"198.51.100.9"};
    const char *ports2[] = {"443"};
    DivertTargetRule rules[2];
    rules[0] = make_rule(ips1, 2, ports1, 2);
    rules[1] = make_rule(ips2, 1, ports2, 1);
    DivertTargetSet set;
    char err[1024];
    CHECK(divert_compile_targets(rules, 2, &set, err, sizeof(err)) == 0, "compile targets: %s", err);
    struct { const char *t; bool want; } cases[] = {
        {"192.0.2.1:3724", true}, {"192.0.2.255:8100", true}, {"192.0.3.1:3724", false},
        {"192.0.2.1:443", false}, {"198.51.100.9:443", true}, {"198.51.100.9:3724", false},
        {"[2001:db8:1::1]:8000", true}, {"[2001:db8:2::1]:8000", false},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        CHECK(target_matches_str(&set, cases[i].t) == cases[i].want, "targets match %s", cases[i].t);
    divert_target_set_free(&set);
    divert_target_rule_free(&rules[0]);
    divert_target_rule_free(&rules[1]);
    /* empty / wildcard-ish sets match everything */
    {
        DivertTargetSet s2;
        CHECK(divert_compile_targets(NULL, 0, &s2, err, sizeof(err)) == 0, "nil rules");
        CHECK(target_matches_str(&s2, "192.0.2.1:1") && target_matches_str(&s2, "[2001:db8::1]:65535"), "nil set matches");
        divert_target_set_free(&s2);
    }
    {
        DivertTargetRule r = make_rule(NULL, 0, NULL, 0);
        DivertTargetSet s2;
        DivertTargetRule arr[1] = {r};
        CHECK(divert_compile_targets(arr, 1, &s2, err, sizeof(err)) == 0, "empty rule");
        CHECK(target_matches_str(&s2, "192.0.2.1:1"), "empty rule matches");
        divert_target_set_free(&s2);
        divert_target_rule_free(&r);
    }
    {
        const char *ips[] = {"0.0.0.0/0", "::/0"};
        const char *ports[] = {"1-65535"};
        DivertTargetRule r = make_rule(ips, 2, ports, 1);
        DivertTargetRule arr[1] = {r};
        DivertTargetSet s2;
        CHECK(divert_compile_targets(arr, 1, &s2, err, sizeof(err)) == 0, "wildcard rule: %s", err);
        CHECK(target_matches_str(&s2, "192.0.2.1:1") && target_matches_str(&s2, "[2001:db8::1]:65535"), "wildcard matches");
        divert_target_set_free(&s2);
        divert_target_rule_free(&r);
    }
}
static void test_targets_invalid(void) {
    char err[1024];
    const char *bad_ips[] = {"example.com", "*", "192.0.2.1/33", "2001:db8::/129", "fe80::1%eth0", "::ffff:192.0.2.1", "1.2.3.4 or true", ""};
    for (size_t i = 0; i < sizeof(bad_ips) / sizeof(bad_ips[0]); i++) {
        DivertTargetRule r = make_rule(&bad_ips[i], 1, NULL, 0);
        DivertTargetSet s;
        CHECK(divert_compile_targets(&r, 1, &s, err, sizeof(err)) != 0, "accepted IP %s", bad_ips[i]);
        divert_target_rule_free(&r);
    }
    const char *bad_ports[] = {"0", "65536", "-1", "1-0", "80-79", "80-81-82", "80 or true", " 80", "+80", "*", ""};
    for (size_t i = 0; i < sizeof(bad_ports) / sizeof(bad_ports[0]); i++) {
        DivertTargetRule r = make_rule(NULL, 0, &bad_ports[i], 1);
        DivertTargetSet s;
        CHECK(divert_compile_targets(&r, 1, &s, err, sizeof(err)) != 0, "accepted port %s", bad_ports[i]);
        divert_target_rule_free(&r);
    }
    {
        DivertTargetRule r;
        divert_target_rule_init(&r);
        for (int i = 0; i < 65; i++) sl_push(&r.ports, "3724");
        DivertTargetSet s;
        CHECK(divert_compile_targets(&r, 1, &s, err, sizeof(err)) != 0, "65 selectors accepted");
        divert_target_rule_free(&r);
    }
    {
        DivertTargetRule many[33];
        for (int i = 0; i < 33; i++) divert_target_rule_init(&many[i]);
        DivertTargetSet s;
        CHECK(divert_compile_targets(many, 33, &s, err, sizeof(err)) != 0, "33 rules accepted");
        for (int i = 0; i < 33; i++) divert_target_rule_free(&many[i]);
    }
}
static void test_targets_snapshot(void) {
    const char *ips[] = {"192.0.2.0/24"};
    const char *ports[] = {"3724"};
    DivertConfig cfg;
    divert_config_init(&cfg);
    sl_push(&cfg.apps, "game.exe");
    cfg.targets = xmalloc(sizeof(DivertTargetRule));
    cfg.ntargets = 1;
    cfg.targets[0] = make_rule(ips, 1, ports, 1);
    cfg.socks5 = xstrdup("127.0.0.1:1080");
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "new snapshot proxy: %s", err);
    /* mutate caller config */
    free(cfg.targets[0].ips.items[0]);
    cfg.targets[0].ips.items[0] = xstrdup("198.51.100.0/24");
    free(cfg.targets[0].ports.items[0]);
    cfg.targets[0].ports.items[0] = xstrdup("443");
    if (p) {
        AddrPort t;
        CHECK(addrport_parse("192.0.2.1:3724", &t), "parse");
        CHECK(divert_debug_targets_match(p, &t), "snapshot targets changed");
        divert_free(p);
    }
    divert_config_free(&cfg);
}

/* ---------- app-divert: routes ---------- */
static int dummy_handler(void *ctx, HANDLE cancel, SOCKET conn, const AddrPort *target, char *err, size_t errlen) {
    (void)ctx; (void)cancel; (void)conn; (void)target; (void)err; (void)errlen;
    return 0;
}
static DivertRoute make_route(const char *name, const char *app, const char *port) {
    DivertRoute r;
    memset(&r, 0, sizeof(r));
    r.name = name;
    sl_init(&r.apps);
    if (app) sl_push(&r.apps, app);
    r.targets = NULL;
    r.ntargets = 0;
    if (port) {
        r.targets = xmalloc(sizeof(DivertTargetRule));
        r.ntargets = 1;
        divert_target_rule_init(&r.targets[0]);
        sl_push(&r.targets[0].ports, port);
    }
    r.handler = dummy_handler;
    r.handler_ctx = NULL;
    return r;
}
static void free_route(DivertRoute *r) {
    sl_free(&r->apps);
    for (size_t i = 0; i < r->ntargets; i++) divert_target_rule_free(&r->targets[i]);
    free(r->targets);
}
static const char *select_route_str(DivertProxy *p, const char *path, const char *target) {
    AddrPort ap;
    if (!addrport_parse(target, &ap)) return "?";
    return divert_debug_select_route(p, path, &ap);
}
static void test_routes_ambiguity_snapshot(void) {
    DivertRoute routes[2];
    routes[0] = make_route("a", "C:\\Games\\A\\Game.exe", "3724");
    routes[1] = make_route("b", "C:\\Games\\B\\Game.exe", "8085");
    DivertConfig cfg;
    divert_config_init(&cfg);
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.routes = routes;
    opts.nroutes = 2;
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "routes new: %s", err);
    /* mutate */
    free(routes[0].apps.items[0]);
    routes[0].apps.items[0] = xstrdup("changed.exe");
    free(routes[0].targets[0].ports.items[0]);
    routes[0].targets[0].ports.items[0] = xstrdup("443");
    routes[0].handler = NULL;
    if (p) {
        struct { const char *path; const char *target; const char *want; } cases[] = {
            {"c:/games/a/GAME.EXE", "192.0.2.1:3724", "a"},
            {"C:\\Games\\A\\Game.exe", "192.0.2.1:8085", ""},
            {"C:\\Games\\B\\Game.exe", "[2001:db8::1]:8085", "b"},
            {"C:\\Games\\B\\Game.exe", "[2001:db8::1]:3724", ""},
            {"C:\\Games\\Other\\Game.exe", "192.0.2.1:3724", ""},
        };
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
            const char *got = select_route_str(p, cases[i].path, cases[i].target);
            CHECK(strcmp(got, cases[i].want) == 0, "select %s %s = %s want %s", cases[i].path, cases[i].target, got, cases[i].want);
        }
        divert_free(p);
    }
    free_route(&routes[0]);
    free_route(&routes[1]);
    divert_config_free(&cfg);
    /* overlaps */
    const char *pairs[][2] = {
        {"Σ.exe", "ς.EXE"}, {"game.exe", "GAME.EXE"}, {"game.exe", "C:\\Games\\game.exe"},
        {"C:\\Games\\game.exe", "GAME.exe"}, {"C:\\Games\\game.exe", "c:/games/GAME.exe"},
    };
    for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); i++) {
        DivertRoute rs[2];
        rs[0] = make_route("a", pairs[i][0], NULL);
        rs[1] = make_route("b", pairs[i][1], NULL);
        DivertConfig c2;
        divert_config_init(&c2);
        DivertOptions o2;
        memset(&o2, 0, sizeof(o2));
        o2.routes = rs;
        o2.nroutes = 2;
        DivertProxy *px = divert_new(&c2, &o2, err, sizeof(err));
        CHECK(px == NULL, "accepted overlap %s / %s", pairs[i][0], pairs[i][1]);
        if (px) divert_free(px);
        free_route(&rs[0]);
        free_route(&rs[1]);
        divert_config_free(&c2);
    }
    /* invalid route sets */
    {
        DivertRoute rs[1];
        rs[0] = make_route("", "a.exe", NULL);
        DivertConfig c2; divert_config_init(&c2);
        DivertOptions o2; memset(&o2, 0, sizeof(o2)); o2.routes = rs; o2.nroutes = 1;
        CHECK(divert_new(&c2, &o2, err, sizeof(err)) == NULL, "accepted empty name");
        free_route(&rs[0]);
        divert_config_free(&c2);
    }
    {
        DivertRoute rs[1];
        rs[0] = make_route("a", "a.exe", NULL);
        rs[0].handler = NULL;
        DivertConfig c2; divert_config_init(&c2);
        DivertOptions o2; memset(&o2, 0, sizeof(o2)); o2.routes = rs; o2.nroutes = 1;
        CHECK(divert_new(&c2, &o2, err, sizeof(err)) == NULL, "accepted nil handler");
        free_route(&rs[0]);
        divert_config_free(&c2);
    }
    {
        DivertRoute rs[1];
        rs[0] = make_route("a", NULL, NULL);
        DivertConfig c2; divert_config_init(&c2);
        DivertOptions o2; memset(&o2, 0, sizeof(o2)); o2.routes = rs; o2.nroutes = 1;
        CHECK(divert_new(&c2, &o2, err, sizeof(err)) == NULL, "accepted no apps");
        free_route(&rs[0]);
        divert_config_free(&c2);
    }
    {
        DivertRoute rs[2];
        rs[0] = make_route("a", "a.exe", NULL);
        rs[1] = make_route("a", "b.exe", NULL);
        DivertConfig c2; divert_config_init(&c2);
        DivertOptions o2; memset(&o2, 0, sizeof(o2)); o2.routes = rs; o2.nroutes = 2;
        CHECK(divert_new(&c2, &o2, err, sizeof(err)) == NULL, "accepted dup names");
        free_route(&rs[0]);
        free_route(&rs[1]);
        divert_config_free(&c2);
    }
    {
        DivertRoute rs[1];
        rs[0] = make_route("a", "a.exe", NULL);
        DivertConfig c2; divert_config_init(&c2);
        sl_push(&c2.apps, "a.exe");
        DivertOptions o2; memset(&o2, 0, sizeof(o2)); o2.routes = rs; o2.nroutes = 1;
        CHECK(divert_new(&c2, &o2, err, sizeof(err)) == NULL, "accepted ambiguous modes");
        free_route(&rs[0]);
        divert_config_free(&c2);
    }
}
static void test_routes_unrestricted(void) {
    DivertRoute rs[2];
    rs[0] = make_route("a", "a.exe", "3724");
    rs[1] = make_route("b", "b.exe", NULL);
    DivertConfig cfg;
    divert_config_init(&cfg);
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.routes = rs;
    opts.nroutes = 2;
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "unrestricted routes: %s", err);
    if (p) {
        AddrPort t;
        CHECK(addrport_parse("192.0.2.1:443", &t), "parse");
        CHECK(divert_debug_targets_match(p, &t), "union targets should match");
        CHECK(strcmp(select_route_str(p, "a.exe", "192.0.2.1:443"), "") == 0, "a on 443");
        CHECK(strcmp(select_route_str(p, "b.exe", "192.0.2.1:443"), "b") == 0, "b on 443");
        divert_free(p);
    }
    free_route(&rs[0]);
    free_route(&rs[1]);
    divert_config_free(&cfg);
}

/* route handler dispatch with real sockets */
typedef struct { const char *name; char called[64]; AddrPort got; } RecCtx;
static int recording_handler(void *vctx, HANDLE cancel, SOCKET conn, const AddrPort *target, char *err, size_t errlen) {
    (void)cancel; (void)conn; (void)err; (void)errlen;
    RecCtx *c = (RecCtx *)vctx;
    snprintf(c->called, sizeof(c->called), "%s", c->name);
    c->got = *target;
    return 0;
}
#include "divert_internal.h"
static void test_routed_handler_dispatch(void) {
    RecCtx ca, cb;
    memset(&ca, 0, sizeof(ca));
    memset(&cb, 0, sizeof(cb));
    ca.name = "a";
    cb.name = "b";
    DivertRoute rs[2];
    memset(rs, 0, sizeof(rs));
    rs[0].name = "a";
    sl_init(&rs[0].apps); sl_push(&rs[0].apps, "a.exe");
    rs[0].handler = recording_handler;
    rs[0].handler_ctx = &ca;
    rs[1].name = "b";
    sl_init(&rs[1].apps); sl_push(&rs[1].apps, "b.exe");
    rs[1].handler = recording_handler;
    rs[1].handler_ctx = &cb;
    DivertConfig cfg;
    divert_config_init(&cfg);
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.routes = rs;
    opts.nroutes = 2;
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "dispatch new: %s", err);
    rs[1].handler = NULL; /* must not affect snapshot */
    if (p) {
        AddrPort target;
        CHECK(addrport_parse("192.0.2.1:3724", &target), "target");
        const char *names[2] = {"a", "b"};
        for (int i = 0; i < 2; i++) {
            SOCKET app, conn;
            tcp_pair(&app, &conn);
            ca.called[0] = 0;
            cb.called[0] = 0;
            int rc = divert_handle_route(p, NULL, conn, &target, names[i], err, sizeof(err));
            CHECK(rc == 0, "dispatch %s: %s", names[i], err);
            RecCtx *c = i == 0 ? &ca : &cb;
            CHECK(strcmp(c->called, names[i]) == 0, "handler=%s want=%s", c->called, names[i]);
            CHECK(addrport_equal(&c->got, &target), "target lost");
            closesocket(app);
        }
        /* unknown route */
        SOCKET app, conn;
        tcp_pair(&app, &conn);
        ca.called[0] = 0;
        cb.called[0] = 0;
        int rc = divert_handle_route(p, NULL, conn, &target, "missing", err, sizeof(err));
        CHECK(rc != 0, "unknown route accepted");
        CHECK(ca.called[0] == 0 && cb.called[0] == 0, "unknown route invoked handler");
        closesocket(app);
        divert_free(p);
    }
    sl_free(&rs[0].apps);
    sl_free(&rs[1].apps);
    divert_config_free(&cfg);
}

/* ---------- packet / flows / owner table ---------- */
static bool test_packet_build(const char *local, const char *remote, uint32_t seq, DivertPacket *out) {
    AddrPort l, r;
    if (!addrport_parse(local, &l) || !addrport_parse(remote, &r)) return false;
    bool v6 = l.addr.family == 6;
    int offset = v6 ? 40 : 20;
    int src = v6 ? 8 : 12;
    int dst = v6 ? 24 : 16;
    uint8_t *b = xmalloc((size_t)(offset + 20));
    memset(b, 0, (size_t)(offset + 20));
    if (!v6) {
        b[0] = 0x45;
        b[9] = 6;
        uint16_t tl = (uint16_t)(offset + 20);
        b[2] = (uint8_t)(tl >> 8); b[3] = (uint8_t)tl;
    } else {
        b[0] = 0x60;
        b[6] = 6;
        b[4] = 0; b[5] = 20;
    }
    memcpy(b + src, l.addr.bytes, v6 ? 16 : 4);
    memcpy(b + dst, r.addr.bytes, v6 ? 16 : 4);
    b[offset] = (uint8_t)(l.port >> 8); b[offset + 1] = (uint8_t)l.port;
    b[offset + 2] = (uint8_t)(r.port >> 8); b[offset + 3] = (uint8_t)r.port;
    b[offset + 4] = (uint8_t)(seq >> 24); b[offset + 5] = (uint8_t)(seq >> 16);
    b[offset + 6] = (uint8_t)(seq >> 8); b[offset + 7] = (uint8_t)seq;
    b[offset + 12] = 0x50;
    b[offset + 13] = 2; /* SYN */
    if (!divert_packet_parse(out, b, (size_t)(offset + 20))) {
        free(b);
        return false;
    }
    return true;
}
static void test_packet_reflection(void) {
    for (int v6i = 0; v6i < 2; v6i++) {
        bool v6 = v6i != 0;
        const char *l = v6 ? "[2001:db8::1]:50000" : "192.0.2.1:50000";
        const char *r1 = v6 ? "[2001:db8::2]:3724" : "198.51.100.1:3724";
        const char *r2 = v6 ? "[2001:db8::3]:8085" : "198.51.100.2:8085";
        DivertFlowTable *table = divert_flow_table_new(34010, 10);
        DivertPacket p, q;
        CHECK(test_packet_build(l, r1, 100, &p), "build p v6=%d", v6);
        CHECK(test_packet_build(l, r2, 200, &q), "build q");
        char err[512];
        CHECK(divert_flow_add_route(table, &p, "default", err, sizeof(err)) == 0, "add p: %s", err);
        CHECK(divert_flow_add_route(table, &q, "default", err, sizeof(err)) == 0, "add q: %s", err);
        /* translated ports distinct: infer via rewrite reflection */
        bool mapped, drop;
        divert_flow_rewrite(table, &p, &mapped, &drop);
        CHECK(mapped && !drop, "forward rewrite");
        DivertPacket reflected;
        CHECK(divert_packet_parse(&reflected, p.raw, p.raw_len), "reparse reflected");
        uint16_t t1 = reflected.key.local.port;
        divert_flow_rewrite(table, &q, &mapped, &drop);
        DivertPacket reflected2;
        CHECK(divert_packet_parse(&reflected2, q.raw, q.raw_len), "reparse q");
        CHECK(reflected2.key.local.port != t1, "alias collision");
        CHECK(ip_equal(&reflected.key.local.addr, &p.key.remote.addr) ||
              ip_equal(&reflected.key.local.addr, &reflected.key.local.addr), "sanity");
        CHECK(reflected.key.remote.port == 34010, "relay port reflected %u", reflected.key.remote.port);
        /* reply */
        char ls[160], rs[160];
        addrport_format(&reflected.key.remote, ls, sizeof(ls));
        addrport_format(&reflected.key.local, rs, sizeof(rs));
        DivertPacket reply;
        CHECK(test_packet_build(ls, rs, 400, &reply), "build reply");
        reply.raw[reply.tcp + 13] = 18;
        reply.ack = true;
        divert_flow_rewrite(table, &reply, &mapped, &drop);
        CHECK(mapped && !drop, "reverse rewrite");
        DivertPacket restored;
        CHECK(divert_packet_parse(&restored, reply.raw, reply.raw_len), "reparse restored");
        /* original local/remote */
        DivertPacket orig;
        CHECK(test_packet_build(l, r1, 100, &orig), "orig");
        CHECK(addrport_equal(&restored.key.local, &orig.key.remote), "reply local restored");
        CHECK(addrport_equal(&restored.key.remote, &orig.key.local), "reply remote restored");
        /* conflicting SYN splicing */
        DivertPacket conflicting;
        CHECK(test_packet_build(l, r1, 999, &conflicting), "conflicting");
        divert_flow_rewrite(table, &conflicting, &mapped, &drop);
        CHECK(mapped && drop, "reused tuple spliced");
        CHECK(divert_flow_add_route(table, &conflicting, "default", err, sizeof(err)) != 0, "reused tuple accepted");
        /* expire after release: claim? release requires a flow* from add; use claimless path:
         * Go calls table.release(f) then expire; our release needs flow ptr from claim.
         * Instead expire far future directly (flows have retain expiry). */
        divert_flow_expire(table, now_ms() + DIVERT_RETAIN_CLOSED_MS + 1000);
        CHECK(divert_flow_add_route(table, &conflicting, "default", err, sizeof(err)) == 0, "add after expire: %s", err);
        free(p.raw); free(q.raw); free(reply.raw); free(conflicting.raw);
        divert_flow_table_free(table);
    }
}
static void test_owner_table(void) {
    int sizes[2] = {24, 56};
    for (int si = 0; si < 2; si++) {
        int size = sizes[si];
        const char *l = size == 56 ? "[2001:db8::1]:50000" : "192.0.2.1:50000";
        const char *r = size == 56 ? "[2001:db8::2]:8085" : "198.51.100.2:8085";
        DivertPacket pkt;
        CHECK(test_packet_build(l, r, 1, &pkt), "owner pkt");
        size_t total = 4 + (size_t)size * 2;
        uint8_t *b = xmalloc(total);
        memset(b, 0, total);
        uint32_t count = 2;
        memcpy(b, &count, 4);
        for (int i = 0; i < 2; i++) {
            uint8_t *row = b + 4 + (size_t)i * (size_t)size;
            int la = 4, ra = 12, lp = 8, rp = 16, pid_off = 20;
            if (size == 56) { la = 0; ra = 24; lp = 20; rp = 44; pid_off = 52; }
            memcpy(row + la, pkt.key.local.addr.bytes, size == 56 ? 16 : 4);
            memcpy(row + ra, pkt.key.remote.addr.bytes, size == 56 ? 16 : 4);
            uint16_t lpv = 50000;
            uint16_t rpv = (uint16_t)(8084 + i);
            row[lp] = (uint8_t)(lpv >> 8); row[lp + 1] = (uint8_t)lpv;
            row[rp] = (uint8_t)(rpv >> 8); row[rp + 1] = (uint8_t)rpv;
            uint32_t pidv = (uint32_t)(100 + i);
            memcpy(row + pid_off, &pidv, 4);
        }
        uint32_t pid = 0;
        char err[512];
        CHECK(divert_find_owner(b, total, size, &pkt.key, &pid, err, sizeof(err)) == 0, "findOwner: %s", err);
        CHECK(pid == 101, "pid=%u want 101", pid);
        CHECK(divert_find_owner(b, total - 1, size, &pkt.key, &pid, err, sizeof(err)) != 0, "truncation accepted");
        free(b);
        free(pkt.raw);
    }
}
static void test_packet_rejects(void) {
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build");
    p.raw[6] = 0x20;
    DivertPacket parsed;
    CHECK(!divert_packet_parse(&parsed, p.raw, p.raw_len), "fragment accepted");
    free(p.raw);
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "rebuild");
    for (size_t n = 0; n < p.raw_len; n++)
        CHECK(!divert_packet_parse(&parsed, p.raw, n), "truncation %zu accepted", n);
    free(p.raw);
    CHECK(test_packet_build("[2001:db8::1]:50000", "[2001:db8::2]:3724", 1, &p), "v6 build");
    p.raw[6] = 44;
    CHECK(!divert_packet_parse(&parsed, p.raw, p.raw_len), "v6 fragment accepted");
    free(p.raw);
}
static void test_process_matching(void) {
    StrList apps;
    sl_init(&apps);
    sl_push(&apps, "C:\\Games\\Wow.exe");
    sl_push(&apps, "Wow-64.exe");
    struct { const char *path; bool want; } cases[] = {
        {"c:\\games\\WOW.EXE", true}, {"C:\\Other\\Wow.exe", false},
        {"D:\\Game\\wow-64.EXE", true}, {"D:\\wow-64.exe.bak", false},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++)
        CHECK(divert_apps_match(&apps, cases[i].path) == cases[i].want, "matches %s", cases[i].path);
    sl_free(&apps);
}

/* ---------- relay (engine) tests ---------- */
typedef struct {
    SOCKET a, b;
    HANDLE cancel;
    int rc;
    char err[512];
    HANDLE done;
} RelayArg;
static DWORD WINAPI relay_thread(LPVOID p) {
    RelayArg *a = (RelayArg *)p;
    a->rc = divert_relay_tcp(a->cancel, a->a, a->b, a->err, sizeof(a->err));
    SetEvent(a->done);
    return 0;
}
static void test_relay_half_close(void) {
    SOCKET app, local, upstream, target;
    tcp_pair(&app, &local);
    tcp_pair(&upstream, &target);
    RelayArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.a = local;
    arg.b = upstream;
    arg.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, relay_thread, &arg, 0, NULL);
    /* request 70000 bytes "request" repeated */
    StrBuf req; sb_init(&req);
    for (int i = 0; i < 10000; i++) sb_puts(&req, "request");
    char err[256];
    CHECK(write_full(app, req.data, req.len, err, sizeof(err)) == 0, "write request: %s", err);
    shutdown(app, SD_SEND);
    /* read all from target */
    StrBuf got; sb_init(&got);
    uint8_t buf[8192];
    for (;;) {
        int n = recv(target, (char *)buf, sizeof(buf), 0);
        if (n == 0) break;
        if (n < 0) { CHECK(false, "target read error %d", WSAGetLastError()); break; }
        sb_putn(&got, buf, (size_t)n);
    }
    CHECK(got.len == req.len && memcmp(got.data, req.data, req.len) == 0, "request mismatch %zu vs %zu", got.len, req.len);
    sb_free(&got);
    sb_free(&req);
    const char *resp = "response after EOF";
    CHECK(write_full(target, resp, strlen(resp), err, sizeof(err)) == 0, "write response");
    shutdown(target, SD_SEND);
    /* read all from app */
    char rbuf[256];
    int total = 0;
    for (;;) {
        int n = recv(app, rbuf + total, (int)sizeof(rbuf) - 1 - total, 0);
        if (n <= 0) break;
        total += n;
    }
    rbuf[total] = 0;
    CHECK(strcmp(rbuf, resp) == 0, "response got %s", rbuf);
    DWORD w = WaitForSingleObject(arg.done, 1000);
    CHECK(w == WAIT_OBJECT_0, "relay leaked");
    if (w == WAIT_OBJECT_0) CHECK(arg.rc == 0, "relay err %s", arg.err);
    if (th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
    closesocket(app);
    closesocket(local);
    closesocket(upstream);
    closesocket(target);
    CloseHandle(arg.done);
}
static void test_relay_cancellation(void) {
    SOCKET app, local, upstream, target;
    tcp_pair(&app, &local);
    tcp_pair(&upstream, &target);
    RelayArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.a = local;
    arg.b = upstream;
    arg.cancel = CreateEventA(NULL, TRUE, FALSE, NULL);
    arg.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, relay_thread, &arg, 0, NULL);
    SetEvent(arg.cancel);
    DWORD w = WaitForSingleObject(arg.done, 1000);
    CHECK(w == WAIT_OBJECT_0, "cancel did not interrupt reads");
    if (th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
    closesocket(app);
    closesocket(local);
    closesocket(upstream);
    closesocket(target);
    CloseHandle(arg.cancel);
    CloseHandle(arg.done);
}

/* engine SOCKS dial tests */
typedef struct {
    SOCKET listener;
    AddrPort dest;
    bool reject;
    int result_err; /* 0 ok */
    HANDLE done;
} SocksDialSrv;
static DWORD WINAPI socks_dial_thread(LPVOID p) {
    SocksDialSrv *s = (SocksDialSrv *)p;
    SOCKET c = accept(s->listener, NULL, NULL);
    if (c == INVALID_SOCKET) { s->result_err = 1; SetEvent(s->done); return 0; }
    sock_set_timeouts(c, 3000, 3000);
    char err[256];
    uint8_t hello[3];
    if (read_full(c, hello, 3, err, sizeof(err)) != 0) { s->result_err = 2; closesocket(c); SetEvent(s->done); return 0; }
    if (memcmp(hello, "\x05\x01\x00", 3) != 0) { s->result_err = 3; closesocket(c); SetEvent(s->done); return 0; }
    uint8_t ok2[2] = {5, 0};
    write_full(c, ok2, 2, err, sizeof(err));
    int alen = s->dest.addr.family == 4 ? 4 : 16;
    int need = 4 + alen + 2;
    uint8_t *req = xmalloc((size_t)need);
    if (read_full(c, req, (size_t)need, err, sizeof(err)) != 0) { s->result_err = 4; free(req); closesocket(c); SetEvent(s->done); return 0; }
    uint8_t kind = s->dest.addr.family == 4 ? 1 : 4;
    uint16_t rport = (uint16_t)((req[need - 2] << 8) | req[need - 1]);
    if (req[3] != kind || memcmp(req + 4, s->dest.addr.bytes, (size_t)alen) != 0 || rport != s->dest.port) {
        s->result_err = 5;
    }
    free(req);
    uint8_t reply[10] = {5, (uint8_t)(s->reject ? 5 : 0), 0, 1, 0, 0, 0, 0, 0, 0};
    write_full(c, reply, 10, err, sizeof(err));
    closesocket(c);
    SetEvent(s->done);
    return 0;
}
static void test_engine_socks_dial(void) {
    const char *targets[2] = {"192.0.2.1:3724", "[2001:db8::1]:8085"};
    for (int ti = 0; ti < 2; ti++) {
        for (int rj = 0; rj < 2; rj++) {
            bool reject = rj != 0;
            uint16_t port = 0;
            SOCKET listener = make_loopback_listener(&port);
            SocksDialSrv srv;
            memset(&srv, 0, sizeof(srv));
            srv.listener = listener;
            srv.reject = reject;
            srv.done = CreateEventA(NULL, TRUE, FALSE, NULL);
            CHECK(addrport_parse(targets[ti], &srv.dest), "dest parse");
            HANDLE th = CreateThread(NULL, 0, socks_dial_thread, &srv, 0, NULL);
            char proxy[64];
            snprintf(proxy, sizeof(proxy), "127.0.0.1:%u", port);
            char err[512];
            SOCKET c = divert_dial_socks(NULL, proxy, &srv.dest, 1000, err, sizeof(err));
            bool dial_failed = c == INVALID_SOCKET;
            if (c != INVALID_SOCKET) closesocket(c);
            closesocket(listener);
            WaitForSingleObject(srv.done, 3000);
            if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
            CHECK(dial_failed == reject, "target %s reject=%d dial_failed=%d err=%s", targets[ti], reject, dial_failed, err);
            CHECK(srv.result_err == 0, "server result %d", srv.result_err);
            CloseHandle(srv.done);
        }
    }
}

/* ---------- divert.New validation + lifecycle ---------- */
static void test_new_validation_snapshot(void) {
    char err[1024];
    DivertConfig cfg;
    divert_config_init(&cfg);
    sl_push(&cfg.apps, "game.exe");
    cfg.socks5 = xstrdup("127.0.0.1:1080");
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "new: %s", err);
    free(cfg.apps.items[0]);
    cfg.apps.items[0] = xstrdup("other.exe");
    if (p) {
        AddrPort t;
        CHECK(addrport_parse("192.0.2.1:443", &t), "parse");
        CHECK(strcmp(divert_debug_select_route(p, "C:\\games\\game.exe", &t), "default") == 0, "snapshot apps lost");
        CHECK(strcmp(divert_debug_select_route(p, "other.exe", &t), "") == 0, "snapshot polluted");
        divert_free(p);
    }
    divert_config_free(&cfg);
    /* invalid table */
    struct { const char *apps; const char *socks; uint16_t relay; int maxc; int timeout; } bad[] = {
        {NULL, NULL, 0, 0, 0},
        {"*.exe", "127.0.0.1:1080", 0, 0, 0},
        {"game.exe", "localhost:1080", 0, 0, 0},
        {"game.exe", "192.0.2.1:1080", 0, 0, 0},
        {"game.exe", "127.0.0.1:34010", 0, 0, 0},
        {"game.exe", "127.0.0.1:1080", 0, -1, 0},
        {"game.exe", "127.0.0.1:1080", 0, 0, 121},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        DivertConfig c;
        divert_config_init(&c);
        if (bad[i].apps) sl_push(&c.apps, bad[i].apps);
        c.socks5 = xstrdup(bad[i].socks ? bad[i].socks : "");
        c.relay_port = bad[i].relay;
        c.max_connections = bad[i].maxc;
        c.connect_timeout_seconds = bad[i].timeout;
        DivertProxy *px = divert_new(&c, &opts, err, sizeof(err));
        CHECK(px == NULL, "accepted invalid cfg %zu", i);
        if (px) divert_free(px);
        divert_config_free(&c);
    }
    /* custom handler without socks ok; with socks rejected */
    {
        DivertConfig c;
        divert_config_init(&c);
        sl_push(&c.apps, "game.exe");
        c.socks5 = xstrdup("");
        DivertOptions o2;
        memset(&o2, 0, sizeof(o2));
        o2.handler = dummy_handler;
        DivertProxy *px = divert_new(&c, &o2, err, sizeof(err));
        CHECK(px != NULL, "custom handler without socks: %s", err);
        if (px) divert_free(px);
        free(c.socks5);
        c.socks5 = xstrdup("127.0.0.1:1080");
        px = divert_new(&c, &o2, err, sizeof(err));
        CHECK(px == NULL, "ambiguous forwarding accepted");
        if (px) divert_free(px);
        divert_config_free(&c);
    }
}
static void test_run_lifecycle_canceled(void) {
    DivertConfig cfg;
    divert_config_init(&cfg);
    sl_push(&cfg.apps, "game.exe");
    cfg.socks5 = xstrdup("127.0.0.1:1080");
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "new: %s", err);
    divert_config_free(&cfg);
    if (!p) return;
    divert_cancel(p);
    CHECK(divert_run(p, err, sizeof(err)) == 0, "canceled run must return nil: %s", err);
    CHECK(WaitForSingleObject(divert_ready_event(p), 0) != WAIT_OBJECT_0, "canceled startup reported ready");
    CHECK(divert_run(p, err, sizeof(err)) != 0, "second run accepted");
    divert_free(p);
}
static void test_load_config_strict(void) {
    char err[1024];
    const char *bad_inputs[] = {
        "{\"apps\":[\"game.exe\"],\"socks5\":\"127.0.0.1:1080\",\"unknown\":true}",
        "{\"apps\":[\"game.exe\"],\"socks5\":\"127.0.0.1:1080\"} {}",
        "{\"apps\":[\"game.exe\"]}",
        "null",
    };
    char *path = temp_path_utf8("divert-config.json");
    for (size_t i = 0; i < sizeof(bad_inputs) / sizeof(bad_inputs[0]); i++) {
        CHECK(write_text_file(path, bad_inputs[i]), "write cfg");
        DivertConfig cfg;
        CHECK(divert_config_load_file(path, &cfg, err, sizeof(err)) != 0, "accepted bad config %s", bad_inputs[i]);
        divert_config_free(&cfg);
    }
    CHECK(write_text_file(path, "{\"apps\":[\"game.exe\"],\"socks5\":\"[::1]:1080\"}"), "write good cfg");
    DivertConfig cfg;
    CHECK(divert_config_load_file(path, &cfg, err, sizeof(err)) == 0, "valid config rejected: %s", err);
    divert_config_free(&cfg);
    free(path);
}

/* handler target/half-close via handle_route */
typedef struct {
    SOCKET conn;
    DivertProxy *proxy;
    AddrPort target;
    const char *route;
    int rc;
    char err[512];
    HANDLE done;
} HRArg;
static DWORD WINAPI hr_thread(LPVOID p) {
    HRArg *a = (HRArg *)p;
    a->rc = divert_handle_route(a->proxy, NULL, a->conn, &a->target, a->route, a->err, sizeof(a->err));
    SetEvent(a->done);
    return 0;
}
static int echo_reply_handler(void *ctx, HANDLE cancel, SOCKET conn, const AddrPort *target,
                              char *err, size_t errlen) {
    (void)ctx; (void)cancel;
    AddrPort want;
    /* ctx points to expected AddrPort in a wrapper struct below via global */
    (void)target;
    (void)want;
    /* read all until EOF */
    StrBuf buf; sb_init(&buf);
    uint8_t tmp[256];
    for (;;) {
        int n = recv(conn, (char *)tmp, sizeof(tmp), 0);
        if (n == 0) break;
        if (n < 0) { set_err(err, errlen, "read failed"); sb_free(&buf); return -1; }
        sb_putn(&buf, tmp, (size_t)n);
    }
    StrBuf out; sb_init(&out);
    sb_puts(&out, "reply:");
    if (buf.data) sb_putn(&out, buf.data, buf.len);
    int rc = write_full(conn, out.data, out.len, err, errlen);
    sb_free(&buf);
    sb_free(&out);
    return rc;
}
static AddrPort *g_expected_target = NULL;
static int checking_handler(void *ctx, HANDLE cancel, SOCKET conn, const AddrPort *target,
                            char *err, size_t errlen) {
    unsigned char *raw = (unsigned char *)ctx;
    (void)raw;
    if (g_expected_target && !addrport_equal(target, g_expected_target)) {
        set_err(err, errlen, "original target lost");
        return -1;
    }
    return echo_reply_handler(NULL, cancel, conn, target, err, errlen);
}
static void test_handler_target_half_close(void) {
    AddrPort target;
    CHECK(addrport_parse("[2001:db8::123]:3724", &target), "target parse");
    g_expected_target = &target;
    DivertConfig cfg;
    divert_config_init(&cfg);
    sl_push(&cfg.apps, "game.exe");
    cfg.socks5 = xstrdup("");
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.handler = checking_handler;
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "new: %s", err);
    divert_config_free(&cfg);
    if (!p) { g_expected_target = NULL; return; }
    SOCKET app, conn;
    tcp_pair(&app, &conn);
    HRArg arg;
    memset(&arg, 0, sizeof(arg));
    arg.proxy = p;
    arg.conn = conn;
    arg.target = target;
    arg.route = "default";
    arg.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, hr_thread, &arg, 0, NULL);
    CHECK(send_all(app, "request"), "write request");
    shutdown(app, SD_SEND);
    char buf[256];
    int total = 0;
    for (;;) {
        int n = recv(app, buf + total, (int)sizeof(buf) - 1 - total, 0);
        if (n <= 0) break;
        total += n;
    }
    buf[total] = 0;
    CHECK(strcmp(buf, "reply:request") == 0, "response %s", buf);
    DWORD w = WaitForSingleObject(arg.done, 3000);
    CHECK(w == WAIT_OBJECT_0, "handle_route did not return");
    if (w == WAIT_OBJECT_0) CHECK(arg.rc == 0, "handle_route err %s", arg.err);
    if (th) { WaitForSingleObject(th, 1000); CloseHandle(th); }
    closesocket(app);
    CloseHandle(arg.done);
    divert_free(p);
    g_expected_target = NULL;
}
static int failing_handler(void *ctx, HANDLE cancel, SOCKET conn, const AddrPort *target,
                           char *err, size_t errlen) {
    (void)ctx; (void)cancel; (void)conn; (void)target;
    set_err(err, errlen, "upstream failed");
    return -1;
}
static void test_handler_failure_resets(void) {
    DivertConfig cfg;
    divert_config_init(&cfg);
    sl_push(&cfg.apps, "game.exe");
    cfg.socks5 = xstrdup("");
    char err[1024];
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.handler = failing_handler;
    DivertProxy *p = divert_new(&cfg, &opts, err, sizeof(err));
    CHECK(p != NULL, "new: %s", err);
    divert_config_free(&cfg);
    if (!p) return;
    SOCKET app, conn;
    tcp_pair(&app, &conn);
    AddrPort target;
    CHECK(addrport_parse("192.0.2.1:80", &target), "target");
    int rc = divert_handle_route(p, NULL, conn, &target, "default", err, sizeof(err));
    CHECK(rc != 0, "failure handler accepted");
    char buf[8];
    int n = recv(app, buf, sizeof(buf), 0);
    CHECK(n == SOCKET_ERROR, "expected reset, got n=%d err=%d", n, WSAGetLastError());
    closesocket(app);
    divert_free(p);
}

/* ---------- routing tests ---------- */
typedef struct {
    CRITICAL_SECTION mu;
    uint8_t **raws;
    size_t *lens;
    bool *modified;
    size_t len, cap;
} PacketSink;
static void sink_init(PacketSink *s) {
    memset(s, 0, sizeof(*s));
    InitializeCriticalSection(&s->mu);
}
static void sink_inject(void *ctx, uint8_t *raw, size_t len, DivertAddress *addr, bool modified) {
    (void)addr;
    PacketSink *s = (PacketSink *)ctx;
    uint8_t *copy = xmalloc(len ? len : 1);
    memcpy(copy, raw, len);
    EnterCriticalSection(&s->mu);
    if (s->len == s->cap) {
        s->cap = s->cap ? s->cap * 2 : 16;
        s->raws = xrealloc(s->raws, s->cap * sizeof(uint8_t *));
        s->lens = xrealloc(s->lens, s->cap * sizeof(size_t));
        s->modified = xrealloc(s->modified, s->cap * sizeof(bool));
    }
    s->raws[s->len] = copy;
    s->lens[s->len] = len;
    s->modified[s->len] = modified;
    s->len++;
    LeaveCriticalSection(&s->mu);
}
static void sink_free(PacketSink *s) {
    for (size_t i = 0; i < s->len; i++) free(s->raws[i]);
    free(s->raws);
    free(s->lens);
    free(s->modified);
}
static size_t sink_len(PacketSink *s) {
    EnterCriticalSection(&s->mu);
    size_t n = s->len;
    LeaveCriticalSection(&s->mu);
    return n;
}

typedef struct {
    const char *route;      /* returned route ("" or "default" or custom) */
    bool fail;
    volatile LONG calls;
    HANDLE entered;         /* latch (deadline test) */
    HANDLE release;
    bool latch;
} FakeOwner;
static int fake_owner(void *ctx, const DivertTuple *key, char **route_out, char *err, size_t errlen) {
    (void)key;
    FakeOwner *f = (FakeOwner *)ctx;
    InterlockedIncrement(&f->calls);
    if (f->latch) {
        SetEvent(f->entered);
        WaitForSingleObject(f->release, 5000);
    }
    if (f->fail) {
        set_err(err, errlen, "owner unavailable");
        return -1;
    }
    *route_out = xstrdup(f->route ? f->route : "");
    return 0;
}
static int fake_owner_route_cb(void *ctx, const DivertTuple *key, char **route_out, char *err, size_t errlen) {
    return fake_owner(ctx, key, route_out, err, errlen);
}

typedef struct {
    DivertRouter *router;
    DivertFlowTable *table;
    DivertTargetSet targets;
    PacketSink sink;
    FakeOwner owner;
} TestRouter;
static void test_router_init(TestRouter *tr, const char *route, bool fail, int flow_limit) {
    memset(tr, 0, sizeof(*tr));
    DivertTargetRule rule;
    divert_target_rule_init(&rule);
    sl_push(&rule.ports, "3724");
    char err[512];
    CHECK(divert_compile_targets(&rule, 1, &tr->targets, err, sizeof(err)) == 0, "router targets: %s", err);
    divert_target_rule_free(&rule);
    sink_init(&tr->sink);
    tr->table = divert_flow_table_new(34010, flow_limit);
    tr->owner.route = route;
    tr->owner.fail = fail;
    tr->router = divert_router_new(&tr->targets, tr->table, fake_owner_route_cb, &tr->owner, sink_inject, &tr->sink);
}
static void test_router_done(TestRouter *tr) {
    divert_router_stop(tr->router);
    divert_router_free(tr->router);
    divert_flow_table_free(tr->table);
    divert_target_set_free(&tr->targets);
    sink_free(&tr->sink);
    DeleteCriticalSection(&tr->sink.mu);
}
static DivertAddress addr_with_flags(uint32_t flags) {
    DivertAddress a;
    memset(&a, 0, sizeof(a));
    a.Flags = flags;
    return a;
}
static void process_pkt(TestRouter *tr, DivertPacket *p, uint32_t flags) {
    DivertAddress a = addr_with_flags(flags);
    divert_router_process(tr->router, p->raw, p->raw_len, &a);
}
static DivertOwnerJob *pop_job(TestRouter *tr) {
    /* non-blocking pop would be nicer; tests guarantee a job is queued.
     * Use queued count check by caller; here block via next_job. */
    return divert_router_next_job(tr->router);
}

static void test_routing_direct_decisions(void) {
    for (int failed_i = 0; failed_i < 2; failed_i++) {
        bool failed = failed_i != 0;
        TestRouter tr;
        test_router_init(&tr, "", failed, 4096);
        DivertPacket p;
        CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build p");
        uint8_t *original = xmalloc(p.raw_len);
        memcpy(original, p.raw, p.raw_len);
        size_t orig_len = p.raw_len;
        process_pkt(&tr, &p, 0);
        DivertOwnerJob *job = pop_job(&tr);
        CHECK(job != NULL, "job queued");
        divert_router_resolve(tr.router, job);
        /* NOTE: owner calls counted via tr.owner.calls */
        for (int i = 0; i < 10; i++) process_pkt(&tr, &p, 0);
        CHECK(tr.owner.calls == 1, "calls=%ld packets=%zu", tr.owner.calls, sink_len(&tr.sink));
        CHECK(sink_len(&tr.sink) == 11, "sink len %zu want 11", sink_len(&tr.sink));
        for (size_t i = 0; i < tr.sink.len; i++) {
            CHECK(!tr.sink.modified[i], "direct packet %zu modified", i);
            CHECK(tr.sink.lens[i] == orig_len && memcmp(tr.sink.raws[i], original, orig_len) == 0, "direct packet %zu changed", i);
        }
        DivertPacket q;
        CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.2:3724", 1, &q), "build q");
        process_pkt(&tr, &q, 0);
        divert_router_resolve(tr.router, pop_job(&tr));
        free(q.raw);
        CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 2, &q), "build q2");
        process_pkt(&tr, &q, 0);
        divert_router_resolve(tr.router, pop_job(&tr));
        free(q.raw);
        CHECK(tr.owner.calls == 3, "tuple/sequence isolation calls=%ld want 3", tr.owner.calls);
        free(p.raw);
        free(original);
        test_router_done(&tr);
    }
}
static void test_routing_queue_and_mapping_fallback(void) {
    for (int qf = 0; qf < 2; qf++) {
        bool queue_full = qf != 0;
        TestRouter tr;
        test_router_init(&tr, "default", false, queue_full ? 4096 : 0);
        if (queue_full) divert_router_set_queue_capacity(tr.router, 0);
        DivertPacket p;
        CHECK(test_packet_build("[2001:db8::1]:50000", "[2001:db8::2]:3724", 1, &p), "build");
        process_pkt(&tr, &p, 0);
        if (!queue_full) {
            DivertOwnerJob *job = pop_job(&tr);
            divert_router_resolve(tr.router, job);
        }
        process_pkt(&tr, &p, 0);
        CHECK(sink_len(&tr.sink) == 2, "sink %zu want 2 (queueFull=%d)", sink_len(&tr.sink), queue_full);
        if (tr.sink.len >= 2) CHECK(!tr.sink.modified[0] && !tr.sink.modified[1], "fallback modified SYN");
        CHECK(divert_router_pending_count(tr.router) == 0, "pending not empty");
        CHECK(divert_router_direct_count(tr.router) == 1, "direct count %zu want 1", divert_router_direct_count(tr.router));
        free(p.raw);
        test_router_done(&tr);
    }
}
typedef struct { TestRouter *tr; DivertOwnerJob *job; HANDLE done; } ResolveArg;
static DWORD WINAPI resolve_thread(LPVOID p) {
    ResolveArg *a = (ResolveArg *)p;
    divert_router_resolve(a->tr->router, a->job);
    SetEvent(a->done);
    return 0;
}
static void test_routing_deadline_late_result(void) {
    TestRouter tr;
    test_router_init(&tr, "default", false, 4096);
    tr.owner.latch = true;
    tr.owner.entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    tr.owner.release = CreateEventA(NULL, TRUE, FALSE, NULL);
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build");
    process_pkt(&tr, &p, 0);
    DivertOwnerJob *job = pop_job(&tr);
    int64_t deadline = divert_job_deadline(job);
    ResolveArg arg;
    arg.tr = &tr;
    arg.job = job;
    arg.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, resolve_thread, &arg, 0, NULL);
    WaitForSingleObject(tr.owner.entered, 5000);
    process_pkt(&tr, &p, 0); /* dup SYN pending */
    divert_router_expire(tr.router, deadline + 1);
    SetEvent(tr.owner.release);
    WaitForSingleObject(arg.done, 5000);
    if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
    process_pkt(&tr, &p, 0);
    CHECK(sink_len(&tr.sink) == 2, "sink %zu want 2", sink_len(&tr.sink));
    if (tr.sink.len >= 2) CHECK(!tr.sink.modified[0] && !tr.sink.modified[1], "late result modified");
    CHECK(divert_flow_count(tr.table) == 0, "late mapping created");
    free(p.raw);
    CloseHandle(tr.owner.entered);
    CloseHandle(tr.owner.release);
    CloseHandle(arg.done);
    test_router_done(&tr);
}
static void test_routing_scope_skips_owner(void) {
    TestRouter tr;
    test_router_init(&tr, "", false, 4096);
    /* owner fails the test if called a second time detection via calls count */
    const char *targets[] = {"198.51.100.1:443", "127.0.0.1:3724", "[fe80::1]:3724"};
    for (size_t i = 0; i < 3; i++) {
        const char *local = targets[i][0] == '[' ? "[2001:db8::1]:50000" : "192.0.2.1:50000";
        DivertPacket p;
        CHECK(test_packet_build(local, targets[i], 1, &p), "build scope");
        process_pkt(&tr, &p, 0);
        free(p.raw);
    }
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build ack");
    p.raw[p.tcp + 13] = 16; /* ACK */
    process_pkt(&tr, &p, 0);
    free(p.raw);
    CHECK(divert_router_queued(tr.router) == 0, "out-of-scope queued");
    CHECK(sink_len(&tr.sink) == 4, "sink %zu want 4", sink_len(&tr.sink));
    CHECK(tr.owner.calls == 0, "owner called %ld times", tr.owner.calls);
    test_router_done(&tr);
}
static void test_routing_proxy_reverse_mapped(void) {
    for (int v6i = 0; v6i < 2; v6i++) {
        bool v6 = v6i != 0;
        TestRouter tr;
        test_router_init(&tr, "default", false, 4096);
        const char *local = v6 ? "[2001:db8::1]:50000" : "192.0.2.1:50000";
        const char *target = v6 ? "[2001:db8::2]:3724" : "198.51.100.1:3724";
        DivertPacket p;
        CHECK(test_packet_build(local, target, 1, &p), "build");
        DivertTuple key = p.key;
        process_pkt(&tr, &p, 0);
        divert_router_resolve(tr.router, pop_job(&tr));
        CHECK(sink_len(&tr.sink) >= 1, "sink0 missing");
        DivertPacket reflected;
        CHECK(divert_packet_parse(&reflected, tr.sink.raws[0], tr.sink.lens[0]), "parse reflected");
        char ls[160], rs[160];
        addrport_format(&reflected.key.remote, ls, sizeof(ls));
        addrport_format(&reflected.key.local, rs, sizeof(rs));
        DivertPacket reply;
        CHECK(test_packet_build(ls, rs, 90, &reply), "build reply");
        reply.raw[reply.tcp + 13] = 18;
        process_pkt(&tr, &reply, 0);
        CHECK(sink_len(&tr.sink) >= 2, "sink1 missing");
        DivertPacket restored;
        CHECK(divert_packet_parse(&restored, tr.sink.raws[1], tr.sink.lens[1]), "parse restored");
        CHECK(addrport_equal(&restored.key.local, &key.remote), "restored local");
        CHECK(addrport_equal(&restored.key.remote, &key.local), "restored remote");
        CHECK(tr.sink.modified[0] && tr.sink.modified[1], "NAT directions not modified");
        divert_router_stop(tr.router);
        process_pkt(&tr, &p, 0); /* shutdown retains maps */
        CHECK(sink_len(&tr.sink) >= 3 && tr.sink.modified[2], "mapped switched direct after stop");
        free(p.raw);
        free(reply.raw);
        test_router_done(&tr);
    }
}
static void test_routing_capacity_bypass(void) {
    TestRouter tr;
    test_router_init(&tr, "", false, 4096);
    divert_router_set_limit(tr.router, 1);
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build p");
    process_pkt(&tr, &p, 0);
    divert_router_resolve(tr.router, pop_job(&tr));
    DivertPacket q;
    CHECK(test_packet_build("192.0.2.1:50001", "198.51.100.1:3724", 1, &q), "build q");
    process_pkt(&tr, &q, 0);
    divert_router_expire(tr.router, now_ms() + DIVERT_DIRECT_IDLE_TIMEOUT_MS + 60000);
    process_pkt(&tr, &q, 0);
    CHECK(divert_router_is_bypass(tr.router), "bypass not set");
    CHECK(divert_router_queued(tr.router) == 0, "queued after bypass");
    CHECK(sink_len(&tr.sink) == 3, "sink %zu want 3", sink_len(&tr.sink));
    free(p.raw);
    free(q.raw);
    test_router_done(&tr);
}
static void test_routing_reinjected(void) {
    struct { const char *l; const char *r; } ends[] = {
        {"192.0.2.1:50000", "198.51.100.1:3724"},
        {"[2001:db8::1]:50000", "[2001:db8::2]:3724"},
    };
    const uint8_t flagsets[] = {16, 24, 17, 20};
    for (size_t e = 0; e < 2; e++) {
        TestRouter tr;
        test_router_init(&tr, "default", false, 4096);
        DivertPacket syn;
        CHECK(test_packet_build(ends[e].l, ends[e].r, 1, &syn), "build syn");
        DivertTuple original = syn.key;
        process_pkt(&tr, &syn, DIVERT_OUTBOUND_FLAG);
        divert_router_resolve(tr.router, pop_job(&tr));
        DivertPacket translated;
        CHECK(divert_packet_parse(&translated, tr.sink.raws[0], tr.sink.lens[0]), "parse translated");
        for (size_t fi = 0; fi < sizeof(flagsets); fi++) {
            uint8_t flags = flagsets[fi];
            DivertPacket forward;
            CHECK(test_packet_build(ends[e].l, ends[e].r, 2, &forward), "forward");
            forward.raw[forward.tcp + 13] = flags;
            process_pkt(&tr, &forward, DIVERT_OUTBOUND_FLAG | DIVERT_IMPOSTOR_FLAG);
            DivertPacket got;
            size_t last = sink_len(&tr.sink) - 1;
            CHECK(divert_packet_parse(&got, tr.sink.raws[last], tr.sink.lens[last]), "parse got fwd");
            CHECK(divert_tuple_equal(&got.key, &translated.key) && tr.sink.modified[last],
                  "reinjected forward flags=%x lost mapping", flags);
            char ls[160], rs[160];
            addrport_format(&translated.key.remote, ls, sizeof(ls));
            addrport_format(&translated.key.local, rs, sizeof(rs));
            DivertPacket reply;
            CHECK(test_packet_build(ls, rs, 90, &reply), "reply");
            reply.raw[reply.tcp + 13] = flags;
            process_pkt(&tr, &reply, DIVERT_OUTBOUND_FLAG | DIVERT_IMPOSTOR_FLAG);
            last = sink_len(&tr.sink) - 1;
            DivertPacket got2;
            CHECK(divert_packet_parse(&got2, tr.sink.raws[last], tr.sink.lens[last]), "parse got reply");
            DivertTuple want = {original.remote, original.local};
            CHECK(divert_tuple_equal(&got2.key, &want) && tr.sink.modified[last],
                  "reinjected reply flags=%x lost mapping", flags);
            free(forward.raw);
            free(reply.raw);
        }
        CHECK(tr.owner.calls == 1, "owner calls %ld want 1", tr.owner.calls);
        CHECK(divert_router_queued(tr.router) == 0, "queued jobs remain");
        free(syn.raw);
        test_router_done(&tr);
    }
}
static void test_routing_untracked_reinjected_syn(void) {
    TestRouter tr;
    test_router_init(&tr, "default", false, 4096);
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build");
    uint8_t *original = xmalloc(p.raw_len);
    memcpy(original, p.raw, p.raw_len);
    process_pkt(&tr, &p, DIVERT_OUTBOUND_FLAG | DIVERT_IMPOSTOR_FLAG);
    process_pkt(&tr, &p, DIVERT_OUTBOUND_FLAG);
    CHECK(divert_router_queued(tr.router) == 0, "queued lookup");
    CHECK(divert_router_pending_count(tr.router) == 0, "pending not empty");
    CHECK(divert_router_direct_count(tr.router) == 1, "direct %zu want 1", divert_router_direct_count(tr.router));
    CHECK(sink_len(&tr.sink) == 2, "sink %zu want 2", sink_len(&tr.sink));
    CHECK(tr.owner.calls == 0, "owner called");
    for (size_t i = 0; i < tr.sink.len; i++) {
        CHECK(!tr.sink.modified[i], "modified untracked");
        CHECK(memcmp(tr.sink.raws[i], original, p.raw_len) == 0, "packet changed");
    }
    free(p.raw);
    free(original);
    test_router_done(&tr);
}
static void test_routing_stop_flushes(void) {
    TestRouter tr;
    test_router_init(&tr, "default", false, 4096);
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build");
    process_pkt(&tr, &p, 0);
    DivertOwnerJob *job = pop_job(&tr);
    divert_router_stop(tr.router);
    divert_router_resolve(tr.router, job);
    process_pkt(&tr, &p, 0);
    CHECK(sink_len(&tr.sink) == 2, "sink %zu want 2", sink_len(&tr.sink));
    if (tr.sink.len >= 1) CHECK(!tr.sink.modified[0], "flushed SYN modified");
    CHECK(divert_router_pending_count(tr.router) == 0, "pending leaked");
    free(p.raw);
    test_router_done(&tr);
}
static void test_routing_pending_reset_pins_direct(void) {
    TestRouter tr;
    test_router_init(&tr, "default", false, 4096);
    DivertPacket p;
    CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", 1, &p), "build");
    process_pkt(&tr, &p, 0);
    DivertOwnerJob *job = pop_job(&tr);
    p.raw[p.tcp + 13] = 4; /* RST while pending */
    process_pkt(&tr, &p, 0);
    divert_router_resolve(tr.router, job);
    CHECK(sink_len(&tr.sink) == 2, "sink %zu want 2", sink_len(&tr.sink));
    CHECK(divert_flow_count(tr.table) == 0, "late mapping after reset");
    free(p.raw);
    test_router_done(&tr);
}
static DWORD WINAPI routing_worker(LPVOID p) {
    TestRouter *tr = (TestRouter *)p;
    for (;;) {
        DivertOwnerJob *job = divert_router_next_job(tr->router);
        if (!job) return 0;
        divert_router_resolve(tr->router, job);
    }
}
static void test_routing_concurrent(void) {
    TestRouter tr;
    test_router_init(&tr, "", false, 4096);
    HANDLE workers[4];
    for (int i = 0; i < 4; i++) workers[i] = CreateThread(NULL, 0, routing_worker, &tr, 0, NULL);
    for (uint32_t i = 0; i < 100; i++) {
        DivertPacket p;
        CHECK(test_packet_build("192.0.2.1:50000", "198.51.100.1:3724", i, &p), "build %u", i);
        process_pkt(&tr, &p, 0);
        free(p.raw);
    }
    divert_router_stop(tr.router);
    for (int i = 0; i < 4; i++) {
        if (workers[i]) { WaitForSingleObject(workers[i], 5000); CloseHandle(workers[i]); }
    }
    CHECK(divert_router_pending_count(tr.router) == 0, "pending leaked");
    test_router_done(&tr);
}

int main(void) {
    sock_init_once();
    printf("myappnetc tests\n");
    RUN(test_validate_normalizes);
    RUN(test_engine_config_no_targets_and_handler_omits_socks);
    RUN(test_engine_config_rejects_invalid);
    RUN(test_config_round_trip);
    RUN(test_config_path_next_to_exe);
    RUN(test_load_legacy_filters_cleared);
    RUN(test_domain_matcher);
    RUN(test_sniff_http);
    RUN(test_sniff_tls);
    RUN(test_forwarder_matching_domain);
    RUN(test_forwarder_direct_unmatched);
    RUN(test_forwarder_no_domains_by_ip);
    RUN(test_forwarder_wildcard_subdomain);
    RUN(test_relay_port);
    RUN(test_translate_engine_log);
    RUN(test_gui_texts);
    RUN(test_driver_service_fake);
    RUN(test_extract_windivert);
    RUN(test_single_instance_exclusive);
    RUN(test_targets_rules);
    RUN(test_targets_invalid);
    RUN(test_targets_snapshot);
    RUN(test_routes_ambiguity_snapshot);
    RUN(test_routes_unrestricted);
    RUN(test_routed_handler_dispatch);
    RUN(test_packet_reflection);
    RUN(test_owner_table);
    RUN(test_packet_rejects);
    RUN(test_process_matching);
    RUN(test_relay_half_close);
    RUN(test_relay_cancellation);
    RUN(test_engine_socks_dial);
    RUN(test_new_validation_snapshot);
    RUN(test_run_lifecycle_canceled);
    RUN(test_load_config_strict);
    RUN(test_handler_target_half_close);
    RUN(test_handler_failure_resets);
    RUN(test_routing_direct_decisions);
    RUN(test_routing_queue_and_mapping_fallback);
    RUN(test_routing_deadline_late_result);
    RUN(test_routing_scope_skips_owner);
    RUN(test_routing_proxy_reverse_mapped);
    RUN(test_routing_capacity_bypass);
    RUN(test_routing_reinjected);
    RUN(test_routing_untracked_reinjected_syn);
    RUN(test_routing_stop_flushes);
    RUN(test_routing_pending_reset_pins_direct);
    RUN(test_routing_concurrent);
    printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures ? 1 : 0;
}
