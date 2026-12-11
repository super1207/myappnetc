#include "driver_svc.h"
#include <string.h>
#include <stdio.h>

#define ERROR_SERVICE_DOES_NOT_EXIST_K 1060u
#define ERROR_SERVICE_MARKED_FOR_DELETE_K 1072u
#define ERROR_SERVICE_NOT_ACTIVE_K 1062u

static const WCHAR *kServiceName = L"WinDivert";

typedef struct {
    SC_HANDLE svc;
} RealSvc;

static int real_control_stop(void *ctx, DWORD *state_out, DWORD *gle_out) {
    RealSvc *r = (RealSvc *)ctx;
    SERVICE_STATUS st;
    if (!ControlService(r->svc, SERVICE_CONTROL_STOP, &st)) {
        *gle_out = GetLastError();
        return -1;
    }
    *state_out = st.dwCurrentState;
    return 0;
}
static int real_query(void *ctx, DWORD *state_out, DWORD *gle_out) {
    RealSvc *r = (RealSvc *)ctx;
    SERVICE_STATUS st;
    if (!QueryServiceStatus(r->svc, &st)) {
        *gle_out = GetLastError();
        return -1;
    }
    *state_out = st.dwCurrentState;
    return 0;
}
static int real_delete(void *ctx, DWORD *gle_out) {
    RealSvc *r = (RealSvc *)ctx;
    if (!DeleteService(r->svc)) {
        *gle_out = GetLastError();
        return -1;
    }
    return 0;
}

int unload_windivert_service(const WinDivertSvcOps *ops, int timeout_ms, char *err, size_t errlen) {
    DWORD state = 0;
    DWORD gle = 0;
    int crc = ops->control_stop(ops->ctx, &state, &gle);
    if (crc != 0 && gle != ERROR_SERVICE_NOT_ACTIVE_K) {
        set_err_win32(err, errlen, "停止 WinDivert 服务失败（可能仍被其他程序使用）：", gle);
        return -1;
    }
    if (crc == 0) {
        int64_t deadline = now_ms() + timeout_ms;
        bool stopped = false;
        while (now_ms() < deadline) {
            gle = 0;
            if (ops->query(ops->ctx, &state, &gle) != 0) {
                set_err_win32(err, errlen, "查询 WinDivert 服务状态：", gle);
                return -1;
            }
            if (state == SERVICE_STOPPED) { stopped = true; break; }
            Sleep(100);
        }
        if (!stopped) {
            /* Go checks status after loop (which may be stale/running) */
            gle = 0;
            DWORD st2 = state;
            if (ops->query(ops->ctx, &st2, &gle) != 0) {
                set_err_win32(err, errlen, "查询 WinDivert 服务状态：", gle);
                return -1;
            }
            if (st2 != SERVICE_STOPPED) {
                set_err(err, errlen, "WinDivert 驱动未能停止");
                return -1;
            }
        }
    }
    gle = 0;
    if (ops->delete_svc(ops->ctx, &gle) != 0 && gle != ERROR_SERVICE_MARKED_FOR_DELETE_K) {
        set_err_win32(err, errlen, "删除 WinDivert 服务：", gle);
        return -1;
    }
    return 0;
}

int unload_windivert_driver(char *err, size_t errlen) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        set_err_win32(err, errlen, "打开服务管理器：", GetLastError());
        return -1;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (!svc) {
        DWORD gle = GetLastError();
        CloseServiceHandle(scm);
        if (gle == ERROR_SERVICE_DOES_NOT_EXIST_K || gle == ERROR_SERVICE_MARKED_FOR_DELETE_K)
            return 0;
        set_err_win32(err, errlen, "打开 WinDivert 服务：", gle);
        return -1;
    }
    RealSvc real;
    real.svc = svc;
    WinDivertSvcOps ops;
    ops.ctx = &real;
    ops.control_stop = real_control_stop;
    ops.query = real_query;
    ops.delete_svc = real_delete;
    int rc = unload_windivert_service(&ops, 5000, err, errlen);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return rc;
}

bool windivert_service_present(void) {
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!scm) return true; /* assume someone else may own it */
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (!svc) {
        DWORD gle = GetLastError();
        CloseServiceHandle(scm);
        return gle != ERROR_SERVICE_DOES_NOT_EXIST_K && gle != ERROR_SERVICE_MARKED_FOR_DELETE_K;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
}
