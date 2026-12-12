#include <stdio.h>
#include "single_instance.h"

static HANDLE g_instance_mutex = NULL;
static uint64_t path_hash;

uint64_t instance_path_hash(void) { return path_hash; }

bool acquire_single_instance(void) {
    WCHAR *path = xmalloc(32768 * sizeof(*path));
    DWORD len = GetModuleFileNameW(NULL, path, 32768);
    if (!len || len >= 32768) {
        DWORD error = GetLastError();
        free(path);
        SetLastError(error);
        return false;
    }
    /* Keep the mutex name short and free of path separators. */
    CharUpperBuffW(path, len);
    uint64_t hash = 14695981039346656037ULL;
    for (DWORD i = 0; i < len; ++i) {
        hash ^= path[i];
        hash *= 1099511628211ULL;
    }
    free(path);
    path_hash = hash;
    WCHAR name[64];
    _snwprintf_s(name, ARRAYSIZE(name), _TRUNCATE, L"Local\\MyAppNet.SingleInstance.%016llX", hash);
    HANDLE h = CreateMutexW(NULL, FALSE, name);
    if (!h) return false;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        SetLastError(ERROR_ALREADY_EXISTS);
        return false;
    }
    g_instance_mutex = h;
    return true;
}

void release_single_instance(void) {
    if (g_instance_mutex) {
        CloseHandle(g_instance_mutex);
        g_instance_mutex = NULL;
    }
}
