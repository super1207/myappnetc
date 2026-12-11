#include "driver_svc.h"
#include <string.h>

#define ERROR_SERVICE_DOES_NOT_EXIST_K 1060u
#define ERROR_SERVICE_MARKED_FOR_DELETE_K 1072u
#define ERROR_SERVICE_NOT_ACTIVE_K 1062u

static const WCHAR *kServiceName = L"WinDivert";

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

    int rc = -1;
    SERVICE_STATUS status;
    DWORD gle;
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &status)) {
        gle = GetLastError();
        if (gle != ERROR_SERVICE_NOT_ACTIVE_K) {
            set_err_win32(err, errlen, "停止 WinDivert 服务失败（可能仍被其他程序使用）：", gle);
            goto cleanup;
        }
    } else {
        int64_t deadline = now_ms() + 5000;
        bool stopped = false;
        while (now_ms() < deadline) {
            if (!QueryServiceStatus(svc, &status)) {
                set_err_win32(err, errlen, "查询 WinDivert 服务状态：", GetLastError());
                goto cleanup;
            }
            if (status.dwCurrentState == SERVICE_STOPPED) {
                stopped = true;
                break;
            }
            Sleep(100);
        }
        if (!stopped) {
            if (!QueryServiceStatus(svc, &status)) {
                set_err_win32(err, errlen, "查询 WinDivert 服务状态：", GetLastError());
                goto cleanup;
            }
            if (status.dwCurrentState != SERVICE_STOPPED) {
                set_err(err, errlen, "WinDivert 驱动未能停止");
                goto cleanup;
            }
        }
    }

    if (!DeleteService(svc)) {
        gle = GetLastError();
        if (gle != ERROR_SERVICE_MARKED_FOR_DELETE_K) {
            set_err_win32(err, errlen, "删除 WinDivert 服务：", gle);
            goto cleanup;
        }
    }
    rc = 0;

cleanup:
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
