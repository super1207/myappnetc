#define COBJMACROS
#include "startup.h"
#include "single_instance.h"
#include <taskschd.h>
#include <sddl.h>
#include <stdio.h>

static HRESULT user_sid(WCHAR **sid) {
    HANDLE token;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return HRESULT_FROM_WIN32(GetLastError());
    DWORD size = sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE;
    TOKEN_USER *user = xmalloc(size);
    BOOL ok = GetTokenInformation(token, TokenUser, user, size, &size) &&
              ConvertSidToStringSidW(user->User.Sid, sid);
    HRESULT hr = ok ? S_OK : HRESULT_FROM_WIN32(GetLastError());
    free(user);
    CloseHandle(token);
    return hr;
}

static HRESULT register_logon(ITaskFolder *folder, BSTR name, WCHAR *sid) {
    WCHAR *exe = xmalloc(32768 * sizeof(*exe));
    DWORD n = GetModuleFileNameW(NULL, exe, 32768);
    if (!n || n >= 32768) {
        HRESULT hr = HRESULT_FROM_WIN32(GetLastError());
        free(exe);
        return hr;
    }
    /* Windows file names cannot contain '<' or '>'; escape '&' in XML text. */
    WCHAR *escaped = xmalloc((5 * (size_t)n + 1) * sizeof(WCHAR));
    WCHAR *out = escaped;
    for (DWORD i = 0; i < n; ++i) {
        if (exe[i] == L'&') { memcpy(out, L"&amp;", 5 * sizeof(WCHAR)); out += 5; }
        else *out++ = exe[i];
    }
    *out = 0;
    free(exe);
    size_t cap = wcslen(escaped) + 2 * wcslen(sid) + 1536;
    WCHAR *xml = xmalloc(cap * sizeof(WCHAR));
    swprintf_s(xml, cap,
        L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
        L"<Triggers><LogonTrigger><UserId>%ls</UserId></LogonTrigger></Triggers>"
        L"<Principals><Principal id=\"User\"><UserId>%ls</UserId>"
        L"<LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel>"
        L"</Principal></Principals><Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>"
        L"<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>"
        L"<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><ExecutionTimeLimit>PT0S</ExecutionTimeLimit>"
        L"</Settings><Actions Context=\"User\"><Exec><Command>%ls</Command><Arguments>--tray</Arguments></Exec></Actions></Task>",
        sid, sid, escaped);
    free(escaped);
    BSTR text = SysAllocString(xml);
    free(xml);
    if (!text) return E_OUTOFMEMORY;
    VARIANT empty = {0};
    IRegisteredTask *task = NULL;
    HRESULT hr = ITaskFolder_RegisterTask(folder, name, text, TASK_CREATE_OR_UPDATE, empty, empty,
                                          TASK_LOGON_INTERACTIVE_TOKEN, empty, &task);
    if (task) IRegisteredTask_Release(task);
    SysFreeString(text);
    return hr;
}

HRESULT startup_task(const bool *desired, bool *enabled) {
    HRESULT init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(init) && init != RPC_E_CHANGED_MODE) return init;
    ITaskService *service = NULL;
    ITaskFolder *folder = NULL;
    IRegisteredTask *task = NULL;
    VARIANT empty = {0};
    WCHAR *sid = NULL;
    BSTR root = SysAllocString(L"\\"), name = NULL;
    HRESULT hr = root ? user_sid(&sid) : E_OUTOFMEMORY;
    if (SUCCEEDED(hr)) {
        WCHAR id[256];
        swprintf_s(id, ARRAYSIZE(id), L"MyAppNet-%016llX-%ls", instance_path_hash(), sid);
        name = SysAllocString(id);
        if (!name) hr = E_OUTOFMEMORY;
    }
    if (SUCCEEDED(hr)) hr = CoCreateInstance(&CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER,
                                             &IID_ITaskService, (void **)&service);
    if (SUCCEEDED(hr)) hr = ITaskService_Connect(service, empty, empty, empty, empty);
    if (SUCCEEDED(hr)) hr = ITaskService_GetFolder(service, root, &folder);
    if (SUCCEEDED(hr)) {
        if (desired) {
            hr = *desired ? register_logon(folder, name, sid) : ITaskFolder_DeleteTask(folder, name, 0);
        } else {
            VARIANT_BOOL active = VARIANT_FALSE;
            hr = ITaskFolder_GetTask(folder, name, &task);
            if (SUCCEEDED(hr)) hr = IRegisteredTask_get_Enabled(task, &active);
            *enabled = active != VARIANT_FALSE;
        }
        if ((!desired || !*desired) && hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)) hr = S_OK;
    }
    if (task) IRegisteredTask_Release(task);
    if (folder) ITaskFolder_Release(folder);
    if (service) ITaskService_Release(service);
    SysFreeString(name);
    SysFreeString(root);
    LocalFree(sid);
    if (SUCCEEDED(init)) CoUninitialize();
    return hr;
}
