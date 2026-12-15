#include "divert_owner.h"
#include <string.h>
#include <stdio.h>
#include <iphlpapi.h>

enum { OWNER_NOT_FOUND = -2 };

/* ---- findOwner (pure) ---- */
static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

int divert_find_owner(const uint8_t *table, size_t len, int row_size,
                      const DivertTuple *key, uint32_t *pid_out, char *err, size_t errlen) {
    if (len < 4 || (row_size != 24 && row_size != 56)) {
        set_err(err, errlen, "invalid TCP owner table");
        return -1;
    }
    uint32_t count = le32(table);
    if ((uint64_t)count > (len - 4) / (size_t)row_size) {
        set_err(err, errlen, "truncated TCP owner table");
        return -1;
    }
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t *row = table + 4 + (size_t)i * (size_t)row_size;
        int la = 4, ra = 12, lp = 8, rp = 16, pid_off = 20, width = 4;
        if (row_size == 56) { la = 0; ra = 24; lp = 20; rp = 44; pid_off = 52; width = 16; }
        if (be16(row + lp) != key->local.port || be16(row + rp) != key->remote.port) continue;
        IpAddr l, r;
        if (width == 4) { l = ip_from_v4(row + la); r = ip_from_v4(row + ra); }
        else { l = ip_from_v6(row + la); r = ip_from_v6(row + ra); }
        if (ip_equal(&l, &key->local.addr) && ip_equal(&r, &key->remote.addr)) {
            uint32_t owner = le32(row + pid_off);
            if (owner != 0) { *pid_out = owner; return 0; }
        }
    }
    char ls[160], rs[160];
    addrport_format(&key->local, ls, sizeof(ls));
    addrport_format(&key->remote, rs, sizeof(rs));
    set_err(err, errlen, "TCP owner not available for %s -> %s", ls, rs);
    return OWNER_NOT_FOUND;
}

/* ---- connectionOwner via GetExtendedTcpTable ---- */
/* Reuse storage and coalesce overlapping requests per address family.
 * A snapshot can serve only lookups that arrived before its query began:
 * a later SYN may be a different owner reusing the same tuple. */
typedef struct {
    CRITICAL_SECTION mu;
    volatile LONG generation;
    uint8_t *bytes;
    DWORD capacity, length;
} OwnerTable;

static int connection_owner(OwnerTable *table, const DivertTuple *key, uint32_t *pid_out,
                            char *err, size_t errlen) {
    LONG observed = InterlockedCompareExchange(&table->generation, 0, 0);
    bool v6 = key->local.addr.family == 6;
    int result = -1;
    EnterCriticalSection(&table->mu);
    if (!table->length || observed == table->generation) {
        InterlockedIncrement(&table->generation);
        table->length = 0;
        for (;;) {
            DWORD size = table->capacity;
            DWORD status = GetExtendedTcpTable(table->bytes, &size, FALSE,
                v6 ? AF_INET6 : AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
            if (status == NO_ERROR && size <= table->capacity) {
                table->length = size;
                break;
            }
            if (status != ERROR_INSUFFICIENT_BUFFER) {
                set_err_win32(err, errlen, "query TCP owners: ", status);
                goto done;
            }
            if (size <= table->capacity) break;
            table->capacity = size <= MAXDWORD - 4096 ? size + 4096 : size;
            table->bytes = xrealloc(table->bytes, table->capacity);
        }
        if (!table->length) {
            set_err(err, errlen, "TCP owner table unavailable");
            goto done;
        }
    }
    result = divert_find_owner(table->bytes, table->length, v6 ? 56 : 24, key, pid_out, err, errlen);
done:
    LeaveCriticalSection(&table->mu);
    return result;
}

/* ---- processMatcher ---- */
typedef struct {
    uint32_t pid;
    HANDLE handle;
    char *path;      /* UTF-8 */
    int64_t expires_ms;
    bool used;
} CacheEntry;

struct DivertProcessMatcher {
    CRITICAL_SECTION mu;
    DivertSelectRouteFn select_route;
    void *select_ctx;
    uint32_t self_pid;
    OwnerTable tables[2];
    CacheEntry *cache;
    size_t cache_cap;
    int64_t next_sweep;
    size_t cache_len;
};

DivertProcessMatcher *divert_matcher_new(DivertSelectRouteFn select_route, void *select_ctx) {
    DivertProcessMatcher *m = xmalloc(sizeof(*m));
    memset(m, 0, sizeof(*m));
    InitializeCriticalSection(&m->mu);
    for (int i = 0; i < 2; i++) InitializeCriticalSection(&m->tables[i].mu);
    m->select_route = select_route;
    m->select_ctx = select_ctx;
    m->self_pid = GetCurrentProcessId();
    return m;
}

static void cache_drop_all(DivertProcessMatcher *m) {
    for (size_t i = 0; i < m->cache_len; i++) {
        CloseHandle(m->cache[i].handle);
        free(m->cache[i].path);
    }
    m->cache_len = 0;
}
void divert_matcher_free(DivertProcessMatcher *m) {
    if (!m) return;
    cache_drop_all(m);
    free(m->cache);
    for (int i = 0; i < 2; i++) {
        DeleteCriticalSection(&m->tables[i].mu);
        free(m->tables[i].bytes);
    }
    DeleteCriticalSection(&m->mu);
    free(m);
}

/* The returned route string is owned by the caller (matches may run
 * concurrently, so a shared scratch buffer would be overwritten/freed). */
static void select_process_route(DivertProcessMatcher *m, const char *path, const AddrPort *remote,
                                 char **route_out, char **app_out) {
    const char *route = m->select_route(m->select_ctx, path, remote);
    *route_out = xstrdup(route ? route : "");
    if (route && *route) {
        const char *base = strrchr(path, '\\');
        *app_out = xstrdup(base ? base + 1 : path);
    }
}

int divert_matcher_matches(DivertProcessMatcher *m, const DivertTuple *key,
                           char **route_out, char **app_out, char *err, size_t errlen) {
    *route_out = NULL;
    *app_out = NULL;
    uint32_t pid = 0;
    OwnerTable *table = &m->tables[key->local.addr.family == 6 ? 1 : 0];
    int rc = connection_owner(table, key, &pid, err, errlen);
    if (rc == OWNER_NOT_FOUND && key->remote.port == 53) return 0;
    if (rc != 0) return -1;
    return divert_match_pid(m, key, pid, route_out, app_out, err, errlen);
}

int divert_match_pid(DivertProcessMatcher *m, const DivertTuple *key, uint32_t pid,
                     char **route_out, char **app_out, char *err, size_t errlen) {
    *route_out = NULL;
    *app_out = NULL;
    if (pid == m->self_pid) {
        *route_out = xstrdup("");
        return 0;
    }
    EnterCriticalSection(&m->mu);
    int64_t now = now_ms();
    for (size_t i = 0; i < m->cache_len; i++) {
        CacheEntry *e = &m->cache[i];
        if (e->pid != pid) continue;
        DWORD st = WaitForSingleObject(e->handle, 0);
        if (st == WAIT_TIMEOUT && now < e->expires_ms) {
            select_process_route(m, e->path, &key->remote, route_out, app_out);
            LeaveCriticalSection(&m->mu);
            return 0;
        }
        CloseHandle(e->handle);
        free(e->path);
        memmove(&m->cache[i], &m->cache[i + 1], (m->cache_len - i - 1) * sizeof(CacheEntry));
        m->cache_len--;
        break;
    }
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!h) {
        DWORD gle = GetLastError();
        LeaveCriticalSection(&m->mu);
        // Access denied is a silent direct decision, with no route or app.
        if (gle == ERROR_ACCESS_DENIED) return 0;
        set_err_win32(err, errlen, "", gle);
        return -1;
    }
    WCHAR namebuf[32768];
    DWORD sz = 32768;
    if (!QueryFullProcessImageNameW(h, 0, namebuf, &sz)) {
        DWORD gle = GetLastError();
        CloseHandle(h);
        LeaveCriticalSection(&m->mu);
        if (gle == ERROR_ACCESS_DENIED) return 0;
        set_err_win32(err, errlen, "", gle);
        return -1;
    }
    if (sz >= 32768) sz = 32767;
    namebuf[sz] = 0;
    char *path = wide_to_utf8(namebuf);
    if (now >= m->next_sweep) {
        m->next_sweep = now + 1000;
        for (size_t i = 0; i < m->cache_len;) {
            if (now >= m->cache[i].expires_ms) {
                CloseHandle(m->cache[i].handle);
                free(m->cache[i].path);
                memmove(&m->cache[i], &m->cache[i + 1], (m->cache_len - i - 1) * sizeof(CacheEntry));
                m->cache_len--;
            } else i++;
        }
    }
    select_process_route(m, path, &key->remote, route_out, app_out);
    if (m->cache_len == m->cache_cap) {
        m->cache_cap = m->cache_cap ? m->cache_cap * 2 : 32;
        m->cache = xrealloc(m->cache, m->cache_cap * sizeof(*m->cache));
    }
    {
        /* ownership of path moves into the cache; never freed by the caller */
        CacheEntry *e = &m->cache[m->cache_len++];
        e->pid = pid;
        e->handle = h;
        e->path = path;
        e->expires_ms = now + 60 * 1000;
        e->used = true;
    }
    LeaveCriticalSection(&m->mu);
    return 0;
}
