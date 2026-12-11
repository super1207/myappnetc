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

DivertDriver *divert_driver_open(const char *dll_dir, const char *filter, char *err, size_t errlen) {
    if (!token_is_elevated()) {
        set_err(err, errlen, "administrator rights required: run app-divert.exe as administrator");
        return NULL;
    }
    WCHAR *dir_w = utf8_to_wide(dll_dir);
    StrBuf path; sb_init(&path);
    sb_printf(&path, "%s\\WinDivert.dll", dll_dir);
    char *path_u = sb_finish(&path);
    WCHAR *path_w = utf8_to_wide(path_u);
    free(path_u);
    HMODULE dll = LoadLibraryExW(path_w, NULL,
                                 LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
    free(dir_w);
    free(path_w);
    if (!dll) {
        DWORD gle = GetLastError();
        char prefix[512];
        snprintf(prefix, sizeof(prefix), "load official x64 WinDivert.dll beside executable: ");
        set_err_win32(err, errlen, prefix, gle);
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
        set_err_win32(err, errlen, "load official x64 WinDivert.dll beside executable: ", GetLastError());
        FreeLibrary(dll);
        free(d);
        return NULL;
    }
    HANDLE h = open_fn(filter, 0 /*WINDIVERT_LAYER_NETWORK*/, 0, 0);
    if (h == INVALID_HANDLE_VALUE) {
        DWORD gle = GetLastError();
        set_err_win32(err, errlen, "WinDivertOpen (official WinDivert64.sys must be beside DLL): ", gle);
        FreeLibrary(dll);
        free(d);
        return NULL;
    }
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

void divert_driver_close(DivertDriver *d) {
    if (!d) return;
    divert_driver_close_handle(d);
    if (InterlockedExchange(&d->dll_freed, 1) == 0) {
        if (d->dll) FreeLibrary(d->dll);
    }
    free(d);
}
