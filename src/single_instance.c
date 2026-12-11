#include "single_instance.h"

static HANDLE g_instance_mutex = NULL;

bool acquire_named_mutex(const char *name_utf8) {
    WCHAR *name = utf8_to_wide(name_utf8);
    HANDLE h = CreateMutexW(NULL, FALSE, name);
    free(name);
    if (!h) return false;
    if (GetLastError() == ERROR_ALREADY_EXISTS) {
        CloseHandle(h);
        return false;
    }
    g_instance_mutex = h;
    return true;
}

bool acquire_single_instance(void) {
    return acquire_named_mutex("Local\\MyAppNet.SingleInstance");
}

void release_single_instance(void) {
    if (g_instance_mutex) {
        CloseHandle(g_instance_mutex);
        g_instance_mutex = NULL;
    }
}
