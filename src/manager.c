#include "manager.h"
#include "domain.h"
#include "forward.h"
#include "relayport.h"
#include "driver_svc.h"
#include "windivert_embed.h"
#include "divert.h"
#include <string.h>
#include <stdio.h>

#define MAX_LOG_LINES 300

typedef struct Session {
    HANDLE done_event;
    HANDLE thread;
    HANDLE ready_thread;
    bool owns_driver;
    DivertProxy *proxy;
    Forwarder *forwarder;
    char *runtime_dir;
    struct Session *next_finished;
} Session;

struct Manager {
    CRITICAL_SECTION mu;
    char *config_path;
    UserConfig config;
    ManagerStatus status;
    char *last_error;
    StrList logs;
    Session *running;
    Session *finished;    /* completed sessions awaiting reap (GUI thread) */
    bool cleaning;
};

const char *manager_status_string(ManagerStatus s) {
    switch (s) {
    case MGR_STARTING: return "starting";
    case MGR_RUNNING: return "running";
    case MGR_STOPPING: return "stopping";
    case MGR_ERROR: return "error";
    default: return "stopped";
    }
}

static void append_log_locked(Manager *m, const char *message) {
    char ts[16];
    log_timestamp_now(ts);
    char *line = xasprintf("%s  %s", ts, message);
    sl_push_owned(&m->logs, line);
    if (m->logs.len > MAX_LOG_LINES) {
        size_t drop = m->logs.len - MAX_LOG_LINES;
        for (size_t i = 0; i < drop; i++) free(m->logs.items[i]);
        memmove(m->logs.items, m->logs.items + drop, MAX_LOG_LINES * sizeof(char *));
        m->logs.len = MAX_LOG_LINES;
    }
}

Manager *manager_new(const char *config_path, char *err, size_t errlen) {
    UserConfig cfg;
    if (load_user_config(config_path, &cfg, err, errlen) != 0) {
        user_config_free(&cfg);
        return NULL;
    }
    Manager *m = xmalloc(sizeof(*m));
    memset(m, 0, sizeof(*m));
    InitializeCriticalSection(&m->mu);
    m->config_path = xstrdup(config_path);
    m->config = cfg;
    m->status = MGR_STOPPED;
    m->last_error = xstrdup("");
    sl_init(&m->logs);
    if (cfg.legacy_filters_cleared)
        append_log_locked(m, "旧版 IP/端口目标过滤已移除。请在“目标域名”中填写域名；留空则全部转发。");
    return m;
}

static void session_free(Session *s);

void manager_reap_finished(Manager *m) {
    EnterCriticalSection(&m->mu);
    Session *list = m->finished;
    m->finished = NULL;
    LeaveCriticalSection(&m->mu);
    while (list) {
        Session *next = list->next_finished;
        session_free(list);
        list = next;
    }
}

void manager_free(Manager *m) {
    if (!m) return;
    manager_reap_finished(m);
    /* sessions are finished by shutdown before free in app flow */
    user_config_free(&m->config);
    free(m->config_path);
    free(m->last_error);
    sl_free(&m->logs);
    DeleteCriticalSection(&m->mu);
    free(m);
}

int manager_save(Manager *m, const UserConfig *cfg_in, char *err, size_t errlen) {
    UserConfig cleaned;
    user_config_copy(&cleaned, cfg_in);
    if (validate_user_config(&cleaned, err, errlen) != 0) {
        user_config_free(&cleaned);
        return -1;
    }
    EnterCriticalSection(&m->mu);
    if (save_user_config(m->config_path, &cleaned, err, errlen) != 0) {
        LeaveCriticalSection(&m->mu);
        user_config_free(&cleaned);
        return -1;
    }
    user_config_free(&m->config);
    m->config = cleaned;
    append_log_locked(m, "配置已保存。重新启动代理后应用更改。");
    LeaveCriticalSection(&m->mu);
    return 0;
}

static void manager_engine_log(void *ctx, const char *line) {
    Manager *m = ctx;
    EnterCriticalSection(&m->mu);
    append_log_locked(m, line);
    LeaveCriticalSection(&m->mu);
}

/* ---- session threads ---- */
typedef struct {
    Manager *mgr;
    Session *session;
} SessionArg;

static void session_finish(Manager *m, Session *current, const char *run_err) {
    bool owns_driver;
    EnterCriticalSection(&m->mu);
    if (m->running != current) {
        LeaveCriticalSection(&m->mu);
        return;
    }
    m->cleaning = true;
    m->status = MGR_STOPPING;
    owns_driver = current->owns_driver;
    LeaveCriticalSection(&m->mu);

    char unload_err[1024];
    unload_err[0] = 0;
    int unload_rc = 0;
    if (owns_driver)
        unload_rc = unload_windivert_driver(unload_err, sizeof(unload_err));

    EnterCriticalSection(&m->mu);
    m->cleaning = false;
    if (run_err && *run_err) {
        m->status = MGR_ERROR;
        free(m->last_error);
        m->last_error = xstrdup(run_err);
        char *line = xasprintf("代理因错误停止：%s", run_err);
        append_log_locked(m, line);
        free(line);
    } else {
        m->status = MGR_STOPPED;
        free(m->last_error);
        m->last_error = xstrdup("");
        append_log_locked(m, "代理已停止。");
    }
    if (!owns_driver) {
        append_log_locked(m, "WinDivert 驱动由其他程序加载，本次未卸载。");
        current->next_finished = m->finished;
        m->finished = current;
        m->running = NULL;
        LeaveCriticalSection(&m->mu);
        return;
    }
    if (unload_rc != 0) {
        char *line = xasprintf("未能卸载 WinDivert 驱动：%s", unload_err);
        append_log_locked(m, line);
        free(line);
        current->next_finished = m->finished;
        m->finished = current;
        m->running = NULL;
        LeaveCriticalSection(&m->mu);
        return;
    }
    append_log_locked(m, "WinDivert 驱动已卸载。");
    /* Do not publish the session for GUI reaping until all cleanup that uses
     * Manager has completed. The run thread signals done_event immediately
     * after this function returns; a GUI poll can then wait for the thread
     * safely, without ever waiting on itself while finish() is still running. */
    current->next_finished = m->finished;
    m->finished = current;
    m->running = NULL;
    LeaveCriticalSection(&m->mu);
}

static DWORD WINAPI session_run_thread(LPVOID arg) {
    SessionArg *sa = (SessionArg *)arg;
    Manager *m = sa->mgr;
    Session *s = sa->session;
    char err[2048];
    err[0] = 0;
    int rc = divert_run(s->proxy, err, sizeof(err));
    session_finish(m, s, rc != 0 ? err : "");
    SetEvent(s->done_event);
    free(sa);
    return 0;
}

static DWORD WINAPI session_ready_thread(LPVOID arg) {
    SessionArg *sa = (SessionArg *)arg;
    Manager *m = sa->mgr;
    Session *s = sa->session;
    HANDLE waits[2] = {divert_ready_event(s->proxy), s->done_event};
    DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
    if (w == WAIT_OBJECT_0) {
        if (WaitForSingleObject(s->done_event, 0) == WAIT_OBJECT_0) {
            free(sa);
            return 0;
        }
        EnterCriticalSection(&m->mu);
        if (m->running == s && m->status == MGR_STARTING) {
            m->status = MGR_RUNNING;
            append_log_locked(m, "代理已就绪。");
        }
        LeaveCriticalSection(&m->mu);
    }
    free(sa);
    return 0;
}

static void session_free(Session *s) {
    if (!s) return;
    if (s->thread) { WaitForSingleObject(s->thread, INFINITE); CloseHandle(s->thread); }
    if (s->ready_thread) { WaitForSingleObject(s->ready_thread, INFINITE); CloseHandle(s->ready_thread); }
    if (s->proxy) divert_free(s->proxy);
    if (s->forwarder) forwarder_free(s->forwarder);
    free(s->runtime_dir);
    if (s->done_event) CloseHandle(s->done_event);
    free(s);
}

int manager_start(Manager *m, const UserConfig *cfg_in, char *err, size_t errlen) {
    manager_reap_finished(m);
    UserConfig cleaned;
    DivertConfig engine;
    user_config_copy(&cleaned, cfg_in);
    if (validate_user_config(&cleaned, err, errlen)) {
        user_config_free(&cleaned);
        return -1;
    }
    divert_config_init(&engine);
    sl_copy_into(&engine.apps, &cleaned.apps);
    engine.relay_port = (uint16_t)cleaned.relay_port;
    DomainMatcher matcher;
    memset(&matcher, 0, sizeof(matcher));
    sl_init(&matcher.exact);
    sl_init(&matcher.suffixes);
    if (domain_compile_list(&cleaned.domains, &matcher, err, errlen) != 0) {
        divert_config_free(&engine);
        user_config_free(&cleaned);
        return -1;
    }
    if (engine.relay_port == 0) {
        uint16_t port = 0;
        AddrPort proxy_addr;
        if (!addrport_parse(cleaned.socks5, &proxy_addr) ||
            find_free_relay_port(proxy_addr.port, &port, err, errlen) != 0) {
            domain_matcher_free(&matcher);
            divert_config_free(&engine);
            user_config_free(&cleaned);
            return -1;
        }
        engine.relay_port = port;
    }
    Forwarder *handler = forwarder_new(cleaned.socks5, &matcher, 10 * 1000);
    handler->allow_unknown_direct = cleaned.allow_unknown_direct;
    forwarder_set_logger(handler, manager_engine_log, m);
    domain_matcher_free(&matcher);
    char *runtime_dir = NULL;
    if (ensure_windivert_runtime(&runtime_dir, err, errlen) != 0) {
        forwarder_free(handler);
        divert_config_free(&engine);
        user_config_free(&cleaned);
        return -1;
    }
    DivertOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.allow_unknown_direct = cleaned.allow_unknown_direct;
    opts.dll_dir = runtime_dir;
    opts.handler = forwarder_handle;
    opts.handler_ctx = handler;
    opts.logger = manager_engine_log;
    opts.logger_ctx = m;
    uint16_t resolved_port = engine.relay_port;
    DivertProxy *proxy = divert_new(&engine, &opts, err, errlen);
    divert_config_free(&engine);
    if (!proxy) {
        forwarder_free(handler);
        free(runtime_dir);
        user_config_free(&cleaned);
        return -1;
    }
    EnterCriticalSection(&m->mu);
    if (m->running != NULL || m->cleaning) {
        LeaveCriticalSection(&m->mu);
        divert_free(proxy);
        forwarder_free(handler);
        free(runtime_dir);
        user_config_free(&cleaned);
        set_err(err, errlen, "interception is already starting or running");
        return -1;
    }
    if (save_user_config(m->config_path, &cleaned, err, errlen) != 0) {
        LeaveCriticalSection(&m->mu);
        divert_free(proxy);
        forwarder_free(handler);
        free(runtime_dir);
        user_config_free(&cleaned);
        return -1;
    }
    Session *session = xmalloc(sizeof(*session));
    memset(session, 0, sizeof(*session));
    session->proxy = proxy;
    session->forwarder = handler;
    session->runtime_dir = runtime_dir;
    session->done_event = CreateEventA(NULL, TRUE, FALSE, NULL);
    if (!session->done_event) goto start_failed;
    session->owns_driver = !windivert_service_present();
    SessionArg *ready = xmalloc(sizeof(*ready));
    ready->mgr = m;
    ready->session = session;
    session->ready_thread = CreateThread(NULL, 0, session_ready_thread, ready, 0, NULL);
    if (!session->ready_thread) {
        free(ready);
        goto start_failed;
    }
    SessionArg *run = xmalloc(sizeof(*run));
    run->mgr = m;
    run->session = session;
    session->thread = CreateThread(NULL, 0, session_run_thread, run, 0, NULL);
    if (!session->thread) {
        free(run);
        goto start_failed;
    }
    /* Both callbacks acquire mu before observing the published session. */
    m->running = session;
    user_config_free(&m->config);
    m->config = cleaned;
    m->status = MGR_STARTING;
    free(m->last_error);
    m->last_error = xstrdup("");
    {
        char *line = xasprintf("正在启动 WinDivert TCP 转发（中继端口 %u，SOCKS5 %s）。", resolved_port, cleaned.socks5);
        append_log_locked(m, line);
        free(line);
    }
    LeaveCriticalSection(&m->mu);
    return 0;

start_failed:
    set_err_win32(err, errlen, "start proxy session: ", GetLastError());
    if (session->done_event) SetEvent(session->done_event);
    LeaveCriticalSection(&m->mu);
    session_free(session);
    user_config_free(&cleaned);
    return -1;
}

bool manager_stop(Manager *m) {
    EnterCriticalSection(&m->mu);
    Session *current = m->running;
    if (!current) {
        LeaveCriticalSection(&m->mu);
        return false;
    }
    if (m->status != MGR_STOPPING) {
        m->status = MGR_STOPPING;
        append_log_locked(m, "正在停止代理；当前转发中的连接将会关闭。");
    }
    LeaveCriticalSection(&m->mu);
    divert_cancel(current->proxy);
    return true;
}

int manager_shutdown(Manager *m, int timeout_ms, char *err, size_t errlen) {
    EnterCriticalSection(&m->mu);
    Session *current = m->running;
    if (current && m->status != MGR_STOPPING) {
        m->status = MGR_STOPPING;
        append_log_locked(m, "应用退出，正在停止代理。");
    }
    LeaveCriticalSection(&m->mu);
    if (!current) return 0;
    divert_cancel(current->proxy);
    DWORD w = WaitForSingleObject(current->done_event, timeout_ms < 0 ? INFINITE : (DWORD)timeout_ms);
    if (w == WAIT_OBJECT_0) {
        /* finish() has moved the session to the finished list; reap it */
        manager_reap_finished(m);
        return 0;
    }
    set_err(err, errlen, "context deadline exceeded");
    return -1;
}

void manager_state(Manager *m, ManagerState *out) {
    memset(out, 0, sizeof(*out));
    EnterCriticalSection(&m->mu);
    out->status = m->status;
    out->last_error = xstrdup(m->last_error);
    user_config_copy(&out->config, &m->config);
    user_config_clean(&out->config);
    out->config_path = xstrdup(m->config_path);
    sl_copy_into(&out->logs, &m->logs);
    LeaveCriticalSection(&m->mu);
}
void manager_state_free(ManagerState *s) {
    free(s->last_error);
    user_config_free(&s->config);
    free(s->config_path);
    sl_free(&s->logs);
}
