#include "divert_driver.h"
#include <string.h>
#include <stdio.h>

typedef HANDLE(WINAPI *PFN_WinDivertOpen)(const char *filter, int layer, int16_t priority, uint64_t flags);
typedef BOOL(WINAPI *PFN_WinDivertRecv)(HANDLE h, void *buffer, UINT length, UINT *recvLen, void *address);
typedef BOOL(WINAPI *PFN_WinDivertSend)(HANDLE h, const void *packet, UINT length, UINT *sendLen, const void *address);
typedef BOOL(WINAPI *PFN_WinDivertHelperCalcChecksums)(void *packet, UINT length, void *address, uint64_t flags);
typedef BOOL(WINAPI *PFN_WinDivertShutdown)(HANDLE h, int how);
typedef BOOL(WINAPI *PFN_WinDivertClose)(HANDLE h);

struct DivertDriver {
    HMODULE dll;
    HANDLE handle;
    PFN_WinDivertOpen open_fn;
    PFN_WinDivertRecv recv;
    PFN_WinDivertSend send;
    PFN_WinDivertHelperCalcChecksums checksum;
    PFN_WinDivertShutdown shutdown;
    PFN_WinDivertClose close_fn;
    volatile LONG handle_closed;
    volatile LONG dll_freed;
};

static bool token_is_elevated(void) {
    HANDLE token = NULL;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
    TOKEN_ELEVATION el;
    DWORD len = 0;
    bool ok = GetTokenInformation(token, TokenElevation, &el, sizeof(el), &len) && el.TokenIsElevated != 0;
    CloseHandle(token);
    return ok;
}

static void *get_proc(HMODULE dll, const char *name) {
    return (void *)GetProcAddress(dll, name);
}

/* ABI checks for WINDIVERT_ADDRESS 2.2 (see address.go in Go source). */
_Static_assert(sizeof(DivertAddress) == 80, "WINDIVERT_ADDRESS must be 80 bytes");
_Static_assert(offsetof(DivertAddress, Data) == 16, "WINDIVERT_ADDRESS.Data must be at offset 16");

DivertDriver *divert_driver_open(const char *dll_dir, const char *filter, int16_t priority, char *err, size_t errlen) {
    if (!token_is_elevated()) {
        set_err(err, errlen, "请以管理员身份运行 MyAppNet");
        return NULL;
    }
    StrBuf path; sb_init(&path);
    sb_printf(&path, "%s\\WinDivert.dll", dll_dir);
    char *path_u = sb_finish(&path);
    WCHAR *path_w = utf8_to_wide(path_u);
    free(path_u);
    HMODULE dll = LoadLibraryExW(path_w, NULL,
                                 LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    DWORD load_error = dll ? ERROR_SUCCESS : GetLastError();
    free(path_w);
    if (!dll) {
        set_err_win32(err, errlen, "加载 WinDivert.dll 失败：", load_error);
        return NULL;
    }
    DivertDriver *d = xmalloc(sizeof(*d));
    memset(d, 0, sizeof(*d));
    d->dll = dll;
    d->recv = (PFN_WinDivertRecv)get_proc(dll, "WinDivertRecv");
    d->send = (PFN_WinDivertSend)get_proc(dll, "WinDivertSend");
    d->checksum = (PFN_WinDivertHelperCalcChecksums)get_proc(dll, "WinDivertHelperCalcChecksums");
    d->shutdown = (PFN_WinDivertShutdown)get_proc(dll, "WinDivertShutdown");
    d->close_fn = (PFN_WinDivertClose)get_proc(dll, "WinDivertClose");
    PFN_WinDivertOpen open_fn = (PFN_WinDivertOpen)get_proc(dll, "WinDivertOpen");
    if (!d->recv || !d->send || !d->checksum || !d->shutdown || !d->close_fn || !open_fn) {
        set_err(err, errlen, "WinDivert.dll 缺少必要接口，请检查运行库版本");
        FreeLibrary(dll);
        free(d);
        return NULL;
    }
    HANDLE h = open_fn(filter, 0 /*WINDIVERT_LAYER_NETWORK*/, priority, 0);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        const char *reason;
        switch (gle) {
        case ERROR_FILE_NOT_FOUND: reason = "未找到 WinDivert64.sys："; break;
        case ERROR_ACCESS_DENIED: reason = "打开 WinDivert 被拒绝，请检查管理员权限："; break;
        case ERROR_INVALID_IMAGE_HASH: reason = "Windows 无法验证 WinDivert 驱动签名："; break;
        case ERROR_DRIVER_FAILED_PRIOR_UNLOAD: reason = "已加载的 WinDivert 驱动可能与当前版本不兼容："; break;
        case ERROR_DRIVER_BLOCKED: reason = "Windows 已阻止 WinDivert 驱动加载："; break;
        default: reason = "打开 WinDivert 失败："; break;
        }
        set_err_win32(err, errlen, reason, gle);
        FreeLibrary(dll);
        free(d);
        return NULL;
    }
    d->open_fn = open_fn;
    d->handle = h;
    return d;
}

int divert_driver_recv(DivertDriver *d, uint8_t *buf, size_t buf_len, uint32_t *recv_len,
                       DivertAddress *addr, char *err, size_t errlen) {
    UINT n = 0;
    BOOL ok = d->recv(d->handle, buf, (UINT)buf_len, &n, addr);
    if (!ok) {
        set_err_win32(err, errlen, "", GetLastError());
        return -1;
    }
    *recv_len = n;
    return 0;
}

int divert_driver_inject(DivertDriver *d, uint8_t *buf, size_t len, DivertAddress *addr,
                         bool modified, char *err, size_t errlen) {
    if (modified) {
        addr->Flags &= ~DIVERT_OUTBOUND_FLAG;
        if (!d->checksum(buf, (UINT)len, addr, 0)) {
            set_err_win32(err, errlen, "calculate checksums: ", GetLastError());
            return -1;
        }
    }
    UINT n = 0;
    BOOL ok = d->send(d->handle, buf, (UINT)len, &n, addr);
    if (!ok) {
        set_err_win32(err, errlen, "", GetLastError());
        return -1;
    }
    if (n != len) {
        set_err(err, errlen, "partial packet injection");
        return -1;
    }
    return 0;
}

int divert_driver_stop_receive(DivertDriver *d, char *err, size_t errlen) {
    if (!d->shutdown(d->handle, 1 /*WINDIVERT_SHUTDOWN_RECV*/)) {
        set_err_win32(err, errlen, "", GetLastError());
        return -1;
    }
    return 0;
}

void divert_driver_close_handle(DivertDriver *d) {
    if (!d) return;
    if (InterlockedExchange(&d->handle_closed, 1) == 0) {
        if (d->close_fn && d->handle && d->handle != INVALID_HANDLE_VALUE) {
            d->close_fn(d->handle);
            d->handle = NULL;
        }
    }
}

/* REFLECT queues existing non-REFLECT handles on open. Shutdown freezes
 * the snapshot; only an empty queue is evidence that the driver is idle. */
static bool driver_idle(DivertDriver *d) {
    enum { REFLECT = 4, SNIFF = 1, RECV_ONLY = 4, NO_INSTALL = 16 };
    HANDLE watch = d->open_fn("true", REFLECT, 0, SNIFF | RECV_ONLY | NO_INSTALL);
    if (watch == INVALID_HANDLE_VALUE) return false;
    DivertAddress addr = {0};
    UINT n = 0;
    bool idle = d->shutdown(watch, 1) && !d->recv(watch, NULL, 0, &n, &addr) &&
                GetLastError() == ERROR_NO_DATA;
    return d->close_fn(watch) && idle;
}

/* Only request a normal stop for the transient driver from our own
 * runtime directory. Never delete, reconfigure or force unload a service. */
static void stop_idle_runtime(DivertDriver *d, const char *dir) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, L"WinDivert", SERVICE_QUERY_CONFIG | SERVICE_STOP);
    CloseServiceHandle(scm);
    if (!svc) return;
    DWORD needed;
    QUERY_SERVICE_CONFIGW *cfg = xmalloc(8192);
    if (QueryServiceConfigW(svc, cfg, 8192, &needed) && cfg->dwServiceType == SERVICE_KERNEL_DRIVER &&
        cfg->dwStartType == SERVICE_DISABLED && cfg->lpBinaryPathName) {
        char *path = xasprintf("%s\\WinDivert64.sys", dir);
        WCHAR *expected = utf8_to_wide(path);
        const WCHAR *actual = cfg->lpBinaryPathName;
        if (wcsncmp(actual, L"\\??\\", 4) == 0) actual += 4;
        if (expected && !_wcsicmp(actual, expected) && driver_idle(d)) {
            SERVICE_STATUS status;
            ControlService(svc, SERVICE_CONTROL_STOP, &status);
        }
        free(expected);
        free(path);
    }
    free(cfg);
    CloseServiceHandle(svc);
}

void divert_driver_close(DivertDriver *d, const char *dir) {
    if (!d) return;
    divert_driver_close_handle(d);
    if (dir && *dir) stop_idle_runtime(d, dir);
    if (InterlockedExchange(&d->dll_freed, 1) == 0) {
        if (d->dll) FreeLibrary(d->dll);
    }
    free(d);
}
