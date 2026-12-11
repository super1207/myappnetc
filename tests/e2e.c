/* End-to-end smoke test for the C engine (requires administrator + WinDivert).
 *
 * 1. starts a local SOCKS5 test server that echoes payload,
 * 2. starts the divert engine for python.exe -> that SOCKS5 server,
 * 3. runs tests/e2e-client.py which connects to a public IP:port,
 * 4. verifies the connection was diverted to SOCKS5 and echoed back.
 *
 * Usage: myappnet-e2e.exe [path-to-python] [path-to-client.py]
 */
#include "util.h"
#include "divert.h"
#include "divert_socks.h"
#include "windivert_embed.h"
#include "relayport.h"
#include "sockutil.h"
#include <stdio.h>
#include <string.h>
#include <stdarg.h>

HINSTANCE g_hInstance = NULL;

static CRITICAL_SECTION g_mu;
static CONDITION_VARIABLE g_cond;
static int g_connects = 0;
static char g_last_dest[512];
static SOCKET g_socks_listener = INVALID_SOCKET;

static void log_line(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    printf("\n");
    fflush(stdout);
}

/* Unbuffered progress marker (survives a crash that loses stdio buffers). */
static void mark(const char *tag) {
    DWORD w = 0;
    HANDLE h = GetStdHandle(STD_ERROR_HANDLE);
    WriteFile(h, tag, (DWORD)strlen(tag), &w, NULL);
    WriteFile(h, "\n", 1, &w, NULL);
}

static DWORD WINAPI socks_conn_thread(LPVOID arg) {
    SOCKET c = (SOCKET)(uintptr_t)arg;
    sock_set_timeouts(c, 5000, 5000);
    char err[256];
    uint8_t greeting[3];
    if (read_full(c, greeting, 3, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    uint8_t ok2[2] = {5, 0};
    if (write_full(c, ok2, 2, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    uint8_t hdr[4];
    if (read_full(c, hdr, 4, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    char dest[512];
    dest[0] = 0;
    if (hdr[3] == 1) {
        uint8_t a[4];
        if (read_full(c, a, 4, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        snprintf(dest, sizeof(dest), "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    } else if (hdr[3] == 4) {
        uint8_t a[16];
        if (read_full(c, a, 16, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        IpAddr ip = ip_from_v6(a);
        ip_format(&ip, dest, sizeof(dest));
    } else if (hdr[3] == 3) {
        uint8_t ln;
        if (read_full(c, &ln, 1, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        if (read_full(c, dest, ln, err, sizeof(err)) != 0) { closesocket(c); return 0; }
        dest[ln] = 0;
    } else {
        closesocket(c);
        return 0;
    }
    uint8_t pb[2];
    if (read_full(c, pb, 2, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    snprintf(dest + strlen(dest), sizeof(dest) - strlen(dest), ":%u",
             (unsigned)((pb[0] << 8) | pb[1]));
    EnterCriticalSection(&g_mu);
    g_connects++;
    snprintf(g_last_dest, sizeof(g_last_dest), "%s", dest);
    WakeAllConditionVariable(&g_cond);
    LeaveCriticalSection(&g_mu);
    uint8_t reply[10] = {5, 0, 0, 1, 127, 0, 0, 1, 0, 0};
    if (write_full(c, reply, 10, err, sizeof(err)) != 0) { closesocket(c); return 0; }
    uint8_t buf[8192];
    for (;;) {
        int n = recv(c, (char *)buf, sizeof(buf), 0);
        if (n <= 0) break;
        if (write_full(c, buf, (size_t)n, err, sizeof(err)) != 0) break;
    }
    closesocket(c);
    return 0;
}

static DWORD WINAPI socks_accept_thread(LPVOID arg) {
    (void)arg;
    for (;;) {
        SOCKET c = accept(g_socks_listener, NULL, NULL);
        if (c == INVALID_SOCKET) return 0;
        HANDLE th = CreateThread(NULL, 0, socks_conn_thread, (LPVOID)(uintptr_t)c, 0, NULL);
        if (th) CloseHandle(th); else closesocket(c);
    }
}

typedef struct { DivertProxy *proxy; int rc; char err[1024]; HANDLE done; } RunArg;
static DWORD WINAPI run_thread(LPVOID p) {
    RunArg *a = (RunArg *)p;
    a->rc = divert_run(a->proxy, a->err, sizeof(a->err));
    SetEvent(a->done);
    return 0;
}

static void engine_log(void *ctx, const char *format, const char *a1, const char *a2,
                       const char *a3, const char *a4, const char *a5) {
    (void)ctx;
    log_line("[engine] %s | %s %s %s %s %s", format,
             a1 ? a1 : "", a2 ? a2 : "", a3 ? a3 : "", a4 ? a4 : "", a5 ? a5 : "");
}

int main(int argc, char **argv) {
    const char *python = argc > 1 ? argv[1] : "python";
    const char *client = argc > 2 ? argv[2] : "tests\\e2e-client.py";
    sock_init_once();
    InitializeCriticalSection(&g_mu);
    InitializeConditionVariable(&g_cond);
    printf("=== MyAppNet C engine e2e ===\n");
    fflush(stdout);

    /* 1. SOCKS5 test server on 127.0.0.1:10899 */
    g_socks_listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (g_socks_listener == INVALID_SOCKET) { printf("FAIL: socks socket\n"); return 2; }
    BOOL yes = TRUE;
    setsockopt(g_socks_listener, SOL_SOCKET, SO_REUSEADDR, (const char *)&yes, sizeof(yes));
    struct sockaddr_in in;
    memset(&in, 0, sizeof(in));
    in.sin_family = AF_INET;
    in.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    in.sin_port = htons(10899);
    if (bind(g_socks_listener, (struct sockaddr *)&in, sizeof(in)) != 0 ||
        listen(g_socks_listener, 8) != 0) {
        printf("FAIL: socks bind/listen (port 10899 busy?)\n");
        return 2;
    }
    HANDLE accept_th = CreateThread(NULL, 0, socks_accept_thread, NULL, 0, NULL);
    log_line("SOCKS5 test server listening on 127.0.0.1:10899");

    /* 2. extract embedded WinDivert + start engine for python.exe */
    char err[1024];
    char *runtime_dir = NULL;
    if (ensure_windivert_runtime(&runtime_dir, err, sizeof(err)) != 0) {
        printf("FAIL: ensure_windivert_runtime: %s\n", err);
        return 2;
    }
    log_line("WinDivert runtime dir: %s", runtime_dir);

    uint16_t relay_port = 0;
    if (find_free_relay_port(&relay_port, err, sizeof(err)) != 0) {
        printf("FAIL: find_free_relay_port: %s\n", err);
        return 2;
    }
    DivertConfig cfg;
    divert_config_init(&cfg);
    sl_push(&cfg.apps, "python.exe");
    cfg.socks5 = xstrdup("127.0.0.1:10899");
    cfg.relay_port = relay_port;
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.dll_dir = runtime_dir;
    opts.logger = engine_log;
    DivertProxy *proxy = divert_new(&cfg, &opts, err, sizeof(err));
    divert_config_free(&cfg);
    if (!proxy) {
        printf("FAIL: divert_new: %s\n", err);
        return 2;
    }
    RunArg run;
    memset(&run, 0, sizeof(run));
    run.proxy = proxy;
    run.done = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE run_th = CreateThread(NULL, 0, run_thread, &run, 0, NULL);
    HANDLE waits[2] = {divert_ready_event(proxy), run.done};
    DWORD w = WaitForMultipleObjects(2, waits, FALSE, 10000);
    if (w != WAIT_OBJECT_0) {
        printf("FAIL: engine not ready (rc=%d err=%s)\n", run.rc, run.err);
        divert_cancel(proxy);
        WaitForSingleObject(run.done, 5000);
        return 2;
    }
    log_line("engine ready (relay port %u)", relay_port);

    /* 3. run the python client (CreateProcess: cmd.exe would mis-handle the
     * leading quote of a quoted exe path) */
    char cmd[2048];
    snprintf(cmd, sizeof(cmd), "\"%s\" \"%s\"", python, client);
    log_line("running client: %s", cmd);
    fflush(stdout);
    int sys_rc = -1;
    {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        memset(&pi, 0, sizeof(pi));
        if (CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 20000);
            DWORD code = 0;
            GetExitCodeProcess(pi.hProcess, &code);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            sys_rc = (int)code;
        } else {
            log_line("CreateProcess failed: %lu", GetLastError());
        }
    }
    log_line("client exit code: %d", sys_rc);
    mark("MARK: after-client");

    /* 4. verify diversion reached SOCKS5 */
    EnterCriticalSection(&g_mu);
    int64_t deadline = now_ms() + 5000;
    while (g_connects == 0 && now_ms() < deadline)
        SleepConditionVariableCS(&g_cond, &g_mu, 200);
    int connects = g_connects;
    char dest[512];
    snprintf(dest, sizeof(dest), "%s", g_last_dest);
    LeaveCriticalSection(&g_mu);
    mark("MARK: after-verify");

    divert_cancel(proxy);
    mark("MARK: after-cancel");
    WaitForSingleObject(run.done, 15000);
    mark("MARK: after-run-join");
    if (run_th) CloseHandle(run_th);
    CloseHandle(run.done);
    divert_free(proxy);
    mark("MARK: after-proxy-free");
    free(runtime_dir);
    closesocket(g_socks_listener);
    if (accept_th) { WaitForSingleObject(accept_th, 2000); CloseHandle(accept_th); }
    mark("MARK: after-socks-close");

    printf("--- results ---\n");
    printf("socks connects: %d\n", connects);
    printf("last dest: %s\n", connects ? dest : "(none)");
    bool ok = connects >= 1 && strstr(dest, "93.184.216.34:8443") != NULL && sys_rc == 0;
    printf("%s\n", ok ? "E2E PASS" : "E2E FAIL");
    fflush(stdout);
    mark(ok ? "MARK: E2E PASS" : "MARK: E2E FAIL");
    return ok ? 0 : 1;
}
