#include "windivert_embed.h"
#include <string.h>
#include <stdio.h>

bool windivert_resource_data(int id, const uint8_t **data, size_t *len) {
    HRSRC hrsrc = FindResourceW(NULL, MAKEINTRESOURCEW(id), (LPCWSTR)(ULONG_PTR)RT_RCDATA);
    if (!hrsrc) return false;
    HGLOBAL hg = LoadResource(NULL, hrsrc);
    if (!hg) return false;
    DWORD size = SizeofResource(NULL, hrsrc);
    const void *p = LockResource(hg);
    if (!p) return false;
    *data = (const uint8_t *)p;
    *len = size;
    return true;
}

static bool file_equals(const WCHAR *path, const uint8_t *want, size_t want_len) {
    HANDLE hf = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf == INVALID_HANDLE_VALUE) return false;
    LARGE_INTEGER sz;
    bool ok = false;
    if (GetFileSizeEx(hf, &sz) && sz.QuadPart == (LONGLONG)want_len) {
        uint8_t *buf = xmalloc(want_len ? want_len : 1);
        DWORD read = 0;
        ok = ReadFile(hf, buf, (DWORD)want_len, &read, NULL) && read == want_len &&
             memcmp(buf, want, want_len) == 0;
        free(buf);
    }
    CloseHandle(hf);
    return ok;
}

static bool ensure_dir_wide(const WCHAR *path_w, char *err, size_t errlen) {
    /* CreateDirectory chain (MkdirAll) */
    size_t len = wcslen(path_w);
    WCHAR *tmp = xmalloc((len + 1) * sizeof(WCHAR));
    memcpy(tmp, path_w, (len + 1) * sizeof(WCHAR));
    for (size_t i = 1; i <= len; i++) {
        if (tmp[i] == L'\\' || tmp[i] == L'/' || tmp[i] == 0) {
            WCHAR save = tmp[i];
            tmp[i] = 0;
            if (tmp[0] && !CreateDirectoryW(tmp, NULL)) {
                DWORD gle = GetLastError();
                if (gle != ERROR_ALREADY_EXISTS) {
                    set_err_win32(err, errlen, "创建 WinDivert 运行目录：", gle);
                    free(tmp);
                    return false;
                }
            }
            tmp[i] = save;
        }
    }
    free(tmp);
    return true;
}

static int extract_one(const WCHAR *dir_w, const char *name, int res_id, char *err, size_t errlen) {
    const uint8_t *want = NULL;
    size_t want_len = 0;
    if (!windivert_resource_data(res_id, &want, &want_len)) {
        DWORD gle = GetLastError();
        set_err_win32(err, errlen, "读取内嵌文件：", gle);
        /* Go wraps with the file name: 读取内嵌 %s */
        char *wrapped = xasprintf("读取内嵌 %s：%s", name, err);
        /* keep only the wrapped prefix form */
        snprintf(err, errlen, "%s", wrapped);
        free(wrapped);
        return -1;
    }
    WCHAR name_w[64];
    MultiByteToWideChar(CP_UTF8, 0, name, -1, name_w, 64);
    WCHAR target_w[32768];
    _snwprintf_s(target_w, 32768, _TRUNCATE, L"%s\\%s", dir_w, name_w);
    if (file_equals(target_w, want, want_len)) return 0;
    /* temp file: <name>.<random>.tmp in same dir */
    WCHAR tmp_w[32768];
    HANDLE hf = INVALID_HANDLE_VALUE;
    DWORD gle = 0;
    for (int attempt = 0; attempt < 100 && hf == INVALID_HANDLE_VALUE; attempt++) {
        DWORD rnd = (DWORD)(GetTickCount64() & 0xFFFFFFFFu) ^ (DWORD)(GetCurrentProcessId() * 2654435761u) ^ (DWORD)rand();
        _snwprintf_s(tmp_w, 32768, _TRUNCATE, L"%s\\%s.%08lx.tmp", dir_w, name_w, (unsigned long)rnd);
        hf = CreateFileW(tmp_w, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf == INVALID_HANDLE_VALUE) gle = GetLastError();
    }
    if (hf == INVALID_HANDLE_VALUE) {
        set_err_win32(err, errlen, "释放文件：", gle);
        char *wrapped = xasprintf("释放 %s：%s", name, err + strlen("释放文件："));
        snprintf(err, errlen, "%s", wrapped);
        free(wrapped);
        return -1;
    }
    DWORD written = 0;
    BOOL ok_write = WriteFile(hf, want, (DWORD)want_len, &written, NULL) && written == want_len;
    BOOL ok_flush = ok_write && FlushFileBuffers(hf);
    DWORD gle2 = GetLastError();
    CloseHandle(hf);
    if (!ok_write) {
        DeleteFileW(tmp_w);
        set_err_win32(err, errlen, "写入文件：", gle2);
        char *wrapped = xasprintf("写入 %s：%s", name, err + strlen("写入文件："));
        snprintf(err, errlen, "%s", wrapped);
        free(wrapped);
        return -1;
    }
    if (!ok_flush) {
        DeleteFileW(tmp_w);
        set_err_win32(err, errlen, "刷新文件：", gle2);
        char *wrapped = xasprintf("刷新 %s：%s", name, err + strlen("刷新文件："));
        snprintf(err, errlen, "%s", wrapped);
        free(wrapped);
        return -1;
    }
    if (!MoveFileExW(tmp_w, target_w, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        gle2 = GetLastError();
        DeleteFileW(tmp_w);
        set_err_win32(err, errlen, "替换文件：", gle2);
        char *wrapped = xasprintf("替换 %s（驱动可能正在运行）：%s", name, err + strlen("替换文件："));
        snprintf(err, errlen, "%s", wrapped);
        free(wrapped);
        return -1;
    }
    return 0;
}

int extract_windivert(const char *directory, char *err, size_t errlen) {
    WCHAR *dir_w = utf8_to_wide(directory);
    if (!ensure_dir_wide(dir_w, err, errlen)) {
        free(dir_w);
        return -1;
    }
    static const char *names[2] = {"WinDivert.dll", "WinDivert64.sys"};
    static const int ids[2] = {IDR_WINDIVERT_DLL, IDR_WINDIVERT_SYS};
    for (int i = 0; i < 2; i++) {
        if (extract_one(dir_w, names[i], ids[i], err, errlen) != 0) {
            free(dir_w);
            return -1;
        }
    }
    free(dir_w);
    return 0;
}

int ensure_windivert_runtime(char **out_dir, char *err, size_t errlen) {
    char *dir = exe_directory_utf8();
    if (!dir) {
        set_err_win32(err, errlen, "定位程序目录：", GetLastError());
        return -1;
    }
    if (extract_windivert(dir, err, errlen) != 0) {
        free(dir);
        return -1;
    }
    *out_dir = dir;
    return 0;
}
