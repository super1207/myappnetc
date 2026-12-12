#include "gui.h"
#include "startup.h"
#include "config.h"
#include "walklayout.h"
#include <string.h>
#include <stdio.h>
#include <shellapi.h>
#include <commdlg.h>
#include <windowsx.h>
#include <delayimp.h>
#include <uxtheme.h>

#ifndef EM_SETCUEBANNER
#define EM_SETCUEBANNER 0x1501
#endif

extern HINSTANCE g_hInstance;

#define IDI_APPICON_RES 1
#define APP_VERSION L"v1.1.0"

/* Control ids (parent chain mirrors Walk: main window -> clientComposite ->
 * group/composite containers -> real Win32 controls). */
#define IDC_APPS_EDIT 1002
#define IDC_CHOOSE_EXE 1003
#define IDC_SOCKS_EDIT 1004
#define IDC_DOMAINS_EDIT 1006
#define IDC_SAVE_BUTTON 1007
#define IDC_START_BUTTON 1008
#define IDC_THEME_BUTTON 1009
#define IDC_LOGS_EDIT 1010
#define IDC_STATUS_STATIC 1012   /* inner STATIC of status label */
#define IDC_STATUS_TICK_STATIC 1019
#define IDC_TITLE_STATIC 1013
#define IDC_SUBTITLE_STATIC 1014
#define IDC_CONFIG_STATIC 1016
#define IDC_ICON_STATIC 1017
#define IDC_APPS_HINT_STATIC 1018
#define IDC_CREDIT_STATIC 1020
#define IDC_DOMAINS_HINT_STATIC 1021
#define IDC_SEPARATOR 1023

#define EDIT_DARK_BACKGROUND RGB(0x16, 0x19, 0x20)

/* Walk groupbox/label wrapper windows (parents of the real controls) */
#define IDC_ROOT_COMPOSITE 2000
#define IDC_HEADER_COMPOSITE 2001
#define IDC_TITLE_COMPOSITE 2002
#define IDC_APPS_GROUPBOX 2010
#define IDC_APPS_COMPOSITE 2011
#define IDC_APPS_ROW 2012
#define IDC_PROXY_GROUPBOX 2020
#define IDC_PROXY_COMPOSITE 2021
#define IDC_DOMAINS_GROUPBOX 2030
#define IDC_DOMAINS_COMPOSITE 2031
#define IDC_BUTTONS_ROW 2040
#define IDC_LOGS_GROUPBOX 2050
#define IDC_LOGS_COMPOSITE 2051

#define WM_TRAYICON (WM_APP + 7)

#define ID_TRAY_OPEN 4001
#define ID_TRAY_TOGGLE 4002
#define ID_TRAY_EXIT 4003
#define ID_TRAY_THEME 4004
#define IDC_STARTUP_COLUMN 4010
#define ID_LOGON 4011
#define ID_AUTO_PROXY 4012

char *status_label_text(const char *status) {
    if (strcmp(status, "starting") == 0) return xstrdup("正在启动");
    if (strcmp(status, "running") == 0) return xstrdup("运行中");
    if (strcmp(status, "stopping") == 0) return xstrdup("正在停止");
    if (strcmp(status, "stopped") == 0) return xstrdup("已停止");
    if (strcmp(status, "error") == 0) return xstrdup("错误");
    return xstrdup("未知状态");
}

char *append_line_text(const char *text, const char *value) {
    char *t = trim_space(text);
    if (!*t) {
        free(t);
        return xstrdup(value);
    }
    char *r = xasprintf("%s\r\n%s", t, value);
    free(t);
    return r;
}

typedef struct {
    const char *source;
    const char *translated;
} LocalizeEntry;

static const LocalizeEntry kLocalize[] = {
    {"add at least one application executable name or full path", "请至少填写一个应用程序文件名或完整路径。"},
    {"apps must contain executable names or full paths, without wildcards", "应用程序请填写 exe 文件名或完整路径，不支持通配符。"},
    {"socks5 must be a numeric loopback ip:port", "SOCKS5 地址应填写本机回环 IP 和端口，例如 127.0.0.1:7890。"},
    {"specify either socks5 or handler, not both", "内部配置错误：转发方式不能同时指定 SOCKS5 和自定义处理器。"},
    {"please enter a complete domain", "域名格式无效；请输入完整域名，不要填写 URL、端口或通配符。"},
    {"domain format is invalid", "域名格式无效，请检查域名各段。"},
    {"domain must use ascii", "域名请使用 ASCII、数字、连字符或 punycode 格式。"},
    {"socks5 server must accept noauth", "本机 SOCKS5 服务未接受无认证连接，请检查代理地址、端口和认证设置。"},
    {"socks5 connect failed", "SOCKS5 代理无法连接目标地址。"},
    {"invalid socks5 address type", "SOCKS5 代理返回了不支持的地址类型。"},
    {"interception is already starting or running", "代理正在启动或已经运行。"},
    {"interception is not running", "代理当前未运行。"},
    {"requires windows x64", "代理功能仅支持 Windows 64 位系统。"},
    {"read configuration:", "读取配置文件失败："},
    {"parse configuration:", "解析配置文件失败："},
    {"invalid timeout", "连接超时或最大连接数配置超出范围。"},
    {"listen 0.0.0.0:", "无法监听本机 TCP 中继端口（默认 34010）：端口已被其他程序占用。若系统托盘中还有 MyAppNet 实例，请先右键退出，再重试。"},
    {"administrator rights required", "需要管理员权限：请以管理员身份运行 MyAppNet，并在 UAC 提示中允许。"},
    {"access is denied", "访问被拒绝，请以管理员身份运行 MyAppNet。"},
    {"windivert", "WinDivert 驱动加载失败。请确认驱动文件完整，并以管理员身份启动 MyAppNet。"},
};

char *localize_desktop_error(const char *message) {
    const char *p = message;
    while (*p) {
        uint32_t cp;
        int n = utf8_decode(p, &cp);
        if (cp >= 0x4E00 && cp <= 0x9FFF) return xstrdup(message);
        p += n;
    }
    for (size_t i = 0; i < sizeof(kLocalize) / sizeof(kLocalize[0]); i++)
        if (contains_ascii_fold(message, kLocalize[i].source))
            return xstrdup(kLocalize[i].translated);
    return xasprintf("发生错误：%s", message);
}

void show_fatal_error(const char *title, const char *message) {
    char *loc = localize_desktop_error(message);
    WCHAR *wt = utf8_to_wide(title);
    WCHAR *wm = utf8_to_wide(loc);
    MessageBoxW(NULL, wm, wt, MB_OK | MB_ICONERROR | MB_SETFOREGROUND);
    free(loc);
    free(wt);
    free(wm);
}
void show_notice(const char *title, const char *message) {
    WCHAR *wt = utf8_to_wide(title);
    WCHAR *wm = utf8_to_wide(message);
    MessageBoxW(NULL, wm, wt, MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
    free(wt);
    free(wm);
}

/* ---------------- window implementation ---------------- */

typedef struct {
    Manager *mgr;
    int windivert_priority;
    long long relay_port;
    bool allow_unknown_direct;
    HWND hwnd;
    /* real controls */
    HWND status_static;
    bool status_error;
    HWND apps_edit;
    HWND socks_edit;
    HWND domains_edit;
    HWND logs_edit;
    HWND start_button;
    HWND choose_button;
    HWND save_button;
    HWND startup_column;
    HWND logon_check;
    HWND proxy_check;
    bool auto_start_proxy;
    HWND theme_button;
    HWND title_static;
    HWND subtitle_static;
    HWND credit_static;
    HWND config_static;
    HWND icon_static;
    HWND apps_hint_static;
    HWND domains_hint_static;
    HWND separator;
    HWND apps_groupbox_btn;
    HWND proxy_groupbox_btn;
    HWND domains_groupbox_btn;
    HWND logs_groupbox_btn;
    /* container windows (Walk composite wrappers) */
    HWND root_composite;
    HWND header_composite;
    HWND title_composite;
    HWND apps_groupbox;
    HWND apps_composite;
    HWND apps_row;
    HWND proxy_groupbox;
    HWND proxy_composite;
    HWND domains_groupbox;
    HWND domains_composite;
    HWND buttons_row;
    HWND logs_groupbox;
    HWND logs_composite;
    HICON app_icon;
    HICON app_icon_small;   /* title bar / taskbar small icon */
    HICON app_icon_large;   /* 256px source drawn by the ImageView */
    HICON tray_icon;
    HFONT font_normal;
    HFONT font_bold;
    HFONT font_title;
    HFONT font_small;
    HFONT font_status;
    HFONT font_tick;
    HFONT font_link;
    HBRUSH bg_light;
    HBRUSH bg_dark;
    HBRUSH surface_dark;
    HBRUSH btn_dark;
    bool dark;
    COLORREF status_color;
    bool exiting;
    bool tray_added;
    WCHAR *prev_log_text;
    HWND prev_focus;
    int dpi;
    WLItem *layout_root;
} Gui;

/* ---- light/dark theme (persisted in config.json as "theme") ---- */
static HBRUSH theme_bg_brush(const Gui *g) {
    return (g && g->dark) ? g->bg_dark : (g ? g->bg_light : NULL);
}

typedef HTHEME (WINAPI *OpenNcThemeDataFn)(HWND hwnd, LPCWSTR class_list);
typedef BOOL (WINAPI *AllowDarkModeForWindowFn)(HWND hwnd, BOOL allow);

static HMODULE g_comctl32_for_scrollbar_theme;
static OpenNcThemeDataFn g_open_nc_theme_data;
static bool g_dark_scrollbar_theme;
static bool g_dark_scrollbar_hook_installed;

static HTHEME WINAPI open_nc_theme_data_with_dark_scrollbar(HWND hwnd, LPCWSTR class_list) {
    if (g_dark_scrollbar_theme && class_list && wcscmp(class_list, L"ScrollBar") == 0)
        return g_open_nc_theme_data(NULL, L"Explorer::ScrollBar");
    return g_open_nc_theme_data(hwnd, class_list);
}

/* comctl32 requests the standard ScrollBar theme for native non-client edit
 * scrollbars. Redirect that theme lookup to the Windows Explorer scrollbar
 * theme in dark mode; Windows still paints and handles the scrollbar itself. */
static PIMAGE_THUNK_DATA find_delay_import_ordinal(HMODULE module, LPCSTR dll_name, WORD ordinal) {
    if (!module) return NULL;
    BYTE *base = (BYTE *)module;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE ||
        nt->OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT)
        return NULL;
    IMAGE_DATA_DIRECTORY *directory =
        &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (!directory->VirtualAddress || directory->Size < sizeof(ImgDelayDescr)) return NULL;

    ImgDelayDescr *imports = (ImgDelayDescr *)(base + directory->VirtualAddress);
    size_t count = directory->Size / sizeof(*imports);
    for (size_t i = 0; i < count && imports[i].rvaDLLName; i++) {
        bool uses_rva = (imports[i].grAttrs & dlattrRva) != 0;
        LPCSTR name = uses_rva ? (LPCSTR)(base + imports[i].rvaDLLName)
                               : (LPCSTR)(ULONG_PTR)imports[i].rvaDLLName;
        if (_stricmp(name, dll_name) != 0) continue;

        PIMAGE_THUNK_DATA names = uses_rva ? (PIMAGE_THUNK_DATA)(base + imports[i].rvaINT)
                                           : (PIMAGE_THUNK_DATA)(ULONG_PTR)imports[i].rvaINT;
        PIMAGE_THUNK_DATA addresses = uses_rva ? (PIMAGE_THUNK_DATA)(base + imports[i].rvaIAT)
                                               : (PIMAGE_THUNK_DATA)(ULONG_PTR)imports[i].rvaIAT;
        for (; names->u1.Ordinal; names++, addresses++) {
            if (IMAGE_SNAP_BY_ORDINAL(names->u1.Ordinal) &&
                IMAGE_ORDINAL(names->u1.Ordinal) == ordinal)
                return addresses;
        }
    }
    return NULL;
}

static void install_dark_scrollbar_theme_hook(void) {
    if (g_dark_scrollbar_hook_installed) return;
    HMODULE ux = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ux) return;
    g_open_nc_theme_data = (OpenNcThemeDataFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)49);
    if (!g_open_nc_theme_data) return;

    HMODULE comctl = GetModuleHandleW(L"comctl32.dll");
    if (!comctl) {
        comctl = LoadLibraryExW(L"comctl32.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!comctl) return;
        /* Keep the patched delay-import thunk mapped for the process lifetime. */
        g_comctl32_for_scrollbar_theme = comctl;
    }
    PIMAGE_THUNK_DATA thunk = find_delay_import_ordinal(comctl, "uxtheme.dll", 49);
    if (!thunk) return;

    DWORD old_protect;
    if (!VirtualProtect(&thunk->u1.Function, sizeof(thunk->u1.Function),
                        PAGE_READWRITE, &old_protect))
        return;
    thunk->u1.Function = (ULONG_PTR)open_nc_theme_data_with_dark_scrollbar;
    DWORD ignored;
    VirtualProtect(&thunk->u1.Function, sizeof(thunk->u1.Function), old_protect, &ignored);
    FlushInstructionCache(GetCurrentProcess(), &thunk->u1.Function, sizeof(thunk->u1.Function));
    g_dark_scrollbar_hook_installed = true;
}

/* Undocumented uxtheme dark-mode APIs. No-op where Windows does not expose
 * these entry points. */
static void theme_apply_system_mode(bool dark) {
    g_dark_scrollbar_theme = dark;
    install_dark_scrollbar_theme_hook();
    HMODULE ux = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ux) return;
    typedef int (WINAPI *SetPreferredAppModeFn)(int);
    typedef void (WINAPI *ThemeRefreshFn)(void);
    SetPreferredAppModeFn set_mode =
        (SetPreferredAppModeFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)135);
    ThemeRefreshFn refresh = (ThemeRefreshFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)104);
    ThemeRefreshFn flush = (ThemeRefreshFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)136);
    if (set_mode) set_mode(dark ? 2 /* ForceDark */ : 3 /* ForceLight */);
    if (refresh) refresh();
    if (flush) flush();
    FreeLibrary(ux);
}

static void theme_apply_titlebar(Gui *g) {
    if (!g || !g->hwnd) return;
    HMODULE dwm = LoadLibraryW(L"dwmapi.dll");
    if (!dwm) return;
    typedef HRESULT (WINAPI *DwmSetWindowAttributeFn)(HWND, DWORD, LPCVOID, DWORD);
    DwmSetWindowAttributeFn fn =
        (DwmSetWindowAttributeFn)GetProcAddress(dwm, "DwmSetWindowAttribute");
    if (fn) {
        BOOL v = g->dark ? TRUE : FALSE;
        fn(g->hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &v, sizeof(v));
    }
    FreeLibrary(dwm);
}

static WCHAR *get_text_wide(HWND h) {
    int len = GetWindowTextLengthW(h);
    WCHAR *buf = xmalloc(((size_t)len + 1) * sizeof(WCHAR));
    GetWindowTextW(h, buf, len + 1);
    return buf;
}
static void set_text_utf8(HWND h, const char *s) {
    WCHAR *w = utf8_to_wide(s);
    SetWindowTextW(h, w);
    free(w);
}

static void show_error_box(Gui *g, const char *err) {
    char *loc = localize_desktop_error(err);
    WCHAR *wm = utf8_to_wide(loc);
    MessageBoxW(g->hwnd, wm, L"操作失败", MB_OK | MB_ICONERROR);
    free(loc);
    free(wm);
}
static void show_info_box(Gui *g, const char *title, const char *msg) {
    WCHAR *wt = utf8_to_wide(title);
    WCHAR *wm = utf8_to_wide(msg);
    MessageBoxW(g->hwnd, wm, wt, MB_OK | MB_ICONINFORMATION);
    free(wt);
    free(wm);
}

static HFONT make_font(const WCHAR *family, int points, bool bold, int dpi) {
    /* Match walk.Font.createForDPI exactly: OUT_TT_PRECIS, VARIABLE_PITCH |
     * FF_SWISS. The precision/pitch bits influence glyph extents by 1px. */
    int px = -MulDiv(points, dpi, 72);
    return CreateFontW(px, 0, 0, 0, bold ? FW_BOLD : FW_NORMAL, FALSE, FALSE, FALSE,
                       DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                       CLEARTYPE_QUALITY, VARIABLE_PITCH | FF_SWISS, family);
}

static LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp);

/* Walk handles WM_CTLCOLOR* in every window so that children of a composite
 * inherit the form's background instead of the dialog default (COLOR_BTNFACE,
 * which is visibly darker than the form's F4F6FA). Our composites are plain
 * STATIC windows, so route those messages to the form proc. */
static LRESULT CALLBACK container_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Gui *g = (Gui *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
    case WM_ERASEBKGND:
        if (g && theme_bg_brush(g)) {
            RECT rc;
            GetClientRect(hwnd, &rc);
            FillRect((HDC)wp, &rc, theme_bg_brush(g));
            return 1;
        }
        break;
    case WM_CTLCOLORSTATIC:
    case WM_CTLCOLORBTN:
    case WM_CTLCOLOREDIT:
    case WM_DRAWITEM:
        return window_proc(hwnd, msg, wp, lp);
    case WM_COMMAND:
    case WM_NOTIFY:
        /* Walk widgets forward commands/notifications to their parent chain,
         * so buttons nested in composites still reach the form handler. */
        return SendMessageW(GetAncestor(hwnd, GA_ROOT), msg, wp, lp);
    case WM_SETCURSOR:
        if (g && GetDlgCtrlID((HWND)wp) == IDC_CREDIT_STATIC) {
            SetCursor(LoadCursorW(NULL, (LPCWSTR)(INT_PTR)IDC_HAND));
            return TRUE;
        }
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void init_container(HWND h) {
    if (!h) return;
    SetWindowLongPtrW(h, GWLP_USERDATA,
                      GetWindowLongPtrW(GetAncestor(h, GA_ROOT), GWLP_USERDATA));
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)container_proc);
}

/* Walk composite: a plain child window with null background brush; controls
 * paint their own backgrounds. */
static HWND make_container(HWND parent, int id) {
    HWND h = CreateWindowExW(WS_EX_CONTROLPARENT, L"STATIC", L"",
                             WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_CLIPSIBLINGS | SS_OWNERDRAW,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    init_container(h);
    return h;
}

static HWND make_static(HWND parent, int id, const WCHAR *text, HFONT font, DWORD style) {
    HWND h = CreateWindowExW(0, L"STATIC", text,
                             WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS | SS_LEFT | SS_NOTIFY | style,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    if (h && font) SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    return h;
}

/* Classic (non-themed) buttons/groupboxes honor WM_CTLCOLORBTN colors, so
 * the light/dark themes can recolor them; themed drawing would stay light. */
static void disable_visual_style(HWND h) {
    if (!h) return;
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    if (!ux) return;
    typedef HRESULT (WINAPI *SetWindowThemeFn)(HWND, LPCWSTR, LPCWSTR);
    SetWindowThemeFn fn = (SetWindowThemeFn)GetProcAddress(ux, "SetWindowTheme");
    if (fn) fn(h, L"", NULL);
    FreeLibrary(ux);
}

/* Opt native edit controls into the Windows dark edit theme so their themed
 * text and non-client appearance follow the app's selected color mode. */
static void theme_set_edit(HWND h, bool dark) {
    if (!h) return;
    HMODULE ux = LoadLibraryExW(L"uxtheme.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ux) return;
    typedef HRESULT (WINAPI *SetWindowThemeFn)(HWND, LPCWSTR, LPCWSTR);
    AllowDarkModeForWindowFn allow_dark =
        (AllowDarkModeForWindowFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)133);
    SetWindowThemeFn fn = (SetWindowThemeFn)GetProcAddress(ux, "SetWindowTheme");
    if (allow_dark) allow_dark(h, dark ? TRUE : FALSE);
    if (fn) fn(h, dark ? L"CFD" : NULL, NULL);
    SendMessageW(h, WM_THEMECHANGED, 0, 0);
    FreeLibrary(ux);
}

static void theme_update_edit_controls(Gui *g) {
    HWND edits[] = {g->apps_edit, g->socks_edit, g->domains_edit, g->logs_edit};
    for (size_t i = 0; i < ARRAYSIZE(edits); i++)
        theme_set_edit(edits[i], g->dark);
}

static void exclude_native_scrollbar(HWND hwnd, HDC hdc, int bar_id, const RECT *window_rect) {
    SCROLLBARINFO info;
    ZeroMemory(&info, sizeof(info));
    info.cbSize = sizeof(info);
    if (!GetScrollBarInfo(hwnd, bar_id, &info)) return;
    RECT bar = info.rcScrollBar;
    OffsetRect(&bar, -window_rect->left, -window_rect->top);
    ExcludeClipRect(hdc, bar.left, bar.top, bar.right, bar.bottom);
}

/* WS_EX_CLIENTEDGE is still system drawn as a light 3-D edge in dark mode.
 * Recolor only the edit's non-client frame; native scrollbars are excluded
 * from the paint region and remain fully system drawn/interactive. */
static void paint_edit_dark_border(HWND hwnd) {
    RECT window_rect;
    if (!GetWindowRect(hwnd, &window_rect)) return;
    RECT client_rect;
    GetClientRect(hwnd, &client_rect);
    POINT client_origin = {client_rect.left, client_rect.top};
    ClientToScreen(hwnd, &client_origin);
    OffsetRect(&client_rect, client_origin.x - window_rect.left,
               client_origin.y - window_rect.top);

    int width = window_rect.right - window_rect.left;
    int height = window_rect.bottom - window_rect.top;
    HDC hdc = GetWindowDC(hwnd);
    if (!hdc) return;
    int saved = SaveDC(hdc);
    exclude_native_scrollbar(hwnd, hdc, OBJID_VSCROLL, &window_rect);
    exclude_native_scrollbar(hwnd, hdc, OBJID_HSCROLL, &window_rect);

    HBRUSH border = CreateSolidBrush(RGB(0x4A, 0x52, 0x61));
    RECT band;
    SetRect(&band, 0, 0, width, client_rect.top);
    FillRect(hdc, &band, border);
    SetRect(&band, 0, client_rect.bottom, width, height);
    FillRect(hdc, &band, border);
    SetRect(&band, 0, client_rect.top, client_rect.left, client_rect.bottom);
    FillRect(hdc, &band, border);
    SetRect(&band, client_rect.right, client_rect.top, width, client_rect.bottom);
    FillRect(hdc, &band, border);
    DeleteObject(border);

    if (saved) RestoreDC(hdc, saved);

    DWORD style = (DWORD)GetWindowLongPtrW(hwnd, GWL_STYLE);
    if ((style & (WS_VSCROLL | WS_HSCROLL)) == (WS_VSCROLL | WS_HSCROLL)) {
        SCROLLBARINFO vertical, horizontal;
        ZeroMemory(&vertical, sizeof(vertical));
        ZeroMemory(&horizontal, sizeof(horizontal));
        vertical.cbSize = sizeof(vertical);
        horizontal.cbSize = sizeof(horizontal);
        if (GetScrollBarInfo(hwnd, OBJID_VSCROLL, &vertical) &&
            GetScrollBarInfo(hwnd, OBJID_HSCROLL, &horizontal)) {
            RECT corner = {vertical.rcScrollBar.left, horizontal.rcScrollBar.top,
                           vertical.rcScrollBar.right, horizontal.rcScrollBar.bottom};
            OffsetRect(&corner, -window_rect.left, -window_rect.top);
            if (corner.right > corner.left && corner.bottom > corner.top) {
                HBRUSH background = CreateSolidBrush(EDIT_DARK_BACKGROUND);
                FillRect(hdc, &corner, background);
                DeleteObject(background);
            }
        }
    }

    ReleaseDC(hwnd, hdc);
}

/* EN_CHANGE also covers paste, cut and undo. WM_SETTEXT on a multiline
 * edit does not send it, so handle programmatic updates separately. */
static void update_edit_scrollbars(HWND h) {
    static HWND updating;
    if (updating == h || !(GetWindowLongPtrW(h, GWL_STYLE) & ES_MULTILINE)) return;
    RECT client, area;
    GetClientRect(h, &client);
    if (client.right <= 0 || client.bottom <= 0) return;
    HWND previous = updating;
    updating = h;
    bool logs = GetDlgCtrlID(h) == IDC_LOGS_EDIT;
    HDC dc = GetDC(h);
    HGDIOBJ old = SelectObject(dc, (HFONT)SendMessageW(h, WM_GETFONT, 0, 0));
    TEXTMETRICW tm;
    GetTextMetricsW(dc, &tm);
    int widest = 0;
    if (logs) {
        int len = GetWindowTextLengthW(h);
        WCHAR *text = xmalloc(((size_t)len + 1) * sizeof(WCHAR));
        GetWindowTextW(h, text, len + 1);
        for (WCHAR *line = text; *line;) {
            int n = (int)wcscspn(line, L"\r\n");
            if (n) {
                int width = LOWORD(GetTabbedTextExtentW(dc, line, n, 0, NULL));
                if (width > widest) widest = width;
            }
            line += n;
            if (*line == L'\r') ++line;
            if (*line == L'\n') ++line;
        }
        free(text);
    }
    SelectObject(dc, old);
    ReleaseDC(h, dc);
    /* Start with the full viewport so two bars cannot keep each other visible. */
    LONG_PTR style = GetWindowLongPtrW(h, GWL_STYLE);
    bool v = (style & WS_VSCROLL) != 0, x = (style & WS_HSCROLL) != 0;
    SendMessageW(h, EM_GETRECT, 0, (LPARAM)&area);
    int width = area.right - area.left + (v ? GetSystemMetrics(SM_CXVSCROLL) : 0);
    int height = client.bottom - 2 * area.top + (x ? GetSystemMetrics(SM_CYHSCROLL) : 0);
    int rows = (int)SendMessageW(h, EM_GETLINECOUNT, 0, 0);
    /* Reflow wrapped fields at full width before deciding to keep a bar. */
    if (!logs && v && rows * tm.tmHeight > height &&
        (int)SendMessageW(h, EM_LINEINDEX, 1, 0) >= 0) {
        int breaks = 1;
        int len = GetWindowTextLengthW(h);
        WCHAR *text = xmalloc(((size_t)len + 1) * sizeof(WCHAR));
        GetWindowTextW(h, text, len + 1);
        for (int i = 0; i < len; ++i) if (text[i] == L'\n') ++breaks;
        free(text);
        if (breaks * tm.tmHeight <= height) {
            ShowScrollBar(h, SB_VERT, FALSE);
            v = false;
            rows = (int)SendMessageW(h, EM_GETLINECOUNT, 0, 0);
        }
    }
    bool need_x = logs && widest > width;
    bool need_v = rows * tm.tmHeight > height - (need_x ? GetSystemMetrics(SM_CYHSCROLL) : 0);
    if (logs && need_v && widest > width - GetSystemMetrics(SM_CXVSCROLL)) need_x = true;
    if (x != need_x) ShowScrollBar(h, SB_HORZ, need_x);
    if (v != need_v) ShowScrollBar(h, SB_VERT, need_v);
    updating = previous;
}

static WNDPROC old_edit_proc;

static LRESULT CALLBACK edit_theme_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (!old_edit_proc) return DefWindowProcW(hwnd, msg, wp, lp);
    LRESULT result = CallWindowProcW(old_edit_proc, hwnd, msg, wp, lp);
    if (msg == WM_SIZE || msg == WM_SETTEXT || msg == WM_SETFONT || msg == WM_THEMECHANGED)
        update_edit_scrollbars(hwnd);
    if (msg == WM_NCPAINT) {
        HWND root = GetAncestor(hwnd, GA_ROOT);
        Gui *g = root ? (Gui *)GetWindowLongPtrW(root, GWLP_USERDATA) : NULL;
        if (g && g->dark) paint_edit_dark_border(hwnd);
    }
    return result;
}

static HWND make_button(HWND parent, int id, const WCHAR *text, HFONT font) {
    HWND h = CreateWindowExW(0, L"BUTTON", text,
                             WS_CHILD | WS_TABSTOP | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON | BS_OWNERDRAW,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    if (h && font) SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    disable_visual_style(h);
    return h;
}

static HWND make_edit(HWND parent, int id, HFONT font, DWORD style, DWORD ex) {
    HWND h = CreateWindowExW(ex, L"EDIT", L"",
                             WS_CHILD | WS_TABSTOP | WS_VISIBLE | WS_CLIPSIBLINGS | style,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    theme_set_edit(h, g_dark_scrollbar_theme);
    if (h && font) SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    if (h) SendMessageW(h, EM_SETLIMITTEXT, 1000000, 0);
    if (h) {
        WNDPROC previous = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC,
                                                       (LONG_PTR)edit_theme_proc);
        if (previous && previous != edit_theme_proc) old_edit_proc = previous;
    }
    return h;
}

/* Walk groupbox: wrapper window + inner BS_GROUPBOX BUTTON (id 1). */
static HWND make_groupbox(HWND parent, int id, const WCHAR *title, HFONT font, HWND *out_button) {
    HWND wrapper = make_container(parent, id);
    HWND btn = CreateWindowExW(0, L"STATIC", title, WS_CHILD | WS_VISIBLE | SS_OWNERDRAW,
                               0, 0, 80, 24, wrapper, (HMENU)(INT_PTR)1, g_hInstance, NULL);
    /* Child windows are inserted at the bottom of the Z order by default, so
     * this frame button (created first) would otherwise cover the groupbox's
     * inner composite and all controls in it. Walk keeps the frame below. */
    if (btn) SetWindowPos(btn, HWND_BOTTOM, 0, 0, 0, 0,
                          SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    if (btn && font) SendMessageW(btn, WM_SETFONT, (WPARAM)font, TRUE);
    disable_visual_style(btn);
    if (out_button) *out_button = btn;
    return wrapper;
}

/* Walk's ImageView is a custom widget that paints the icon itself. A plain
 * SS_ICON/SS_OWNERDRAW static would either draw it unscaled or send
 * WM_DRAWITEM to its parent container (never to the main window). */
static LRESULT CALLBACK icon_view_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Gui *g = (Gui *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
    case WM_CREATE:
        SetWindowLongPtrW(hwnd, GWLP_USERDATA,
                          (LONG_PTR)((CREATESTRUCTW *)lp)->lpCreateParams);
        return 0;
    case WM_ERASEBKGND:
        return 1;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        HDC hdc = BeginPaint(hwnd, &ps);
        RECT rc;
        GetClientRect(hwnd, &rc);
        if (g && theme_bg_brush(g)) FillRect(hdc, &rc, theme_bg_brush(g));
        if (g && g->app_icon_large) {
            int w = rc.right - rc.left;
            int h = rc.bottom - rc.top;
            /* ImageViewModeShrink: preserve aspect ratio, center. */
            int s = w < h ? w : h;
            DrawIconEx(hdc, (w - s) / 2, (h - s) / 2, g->app_icon_large,
                       s, s, 0, NULL, DI_NORMAL);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void tray_set_tip(Gui *g, const char *tip_utf8) {
    NOTIFYICONDATAW nid;
    memset(&nid, 0, sizeof(nid));
    nid.cbSize = sizeof(nid);
    nid.hWnd = g->hwnd;
    nid.uID = 1;
    nid.uFlags = NIF_TIP;
    WCHAR *w = utf8_to_wide(tip_utf8);
    wcsncpy_s(nid.szTip, ARRAYSIZE(nid.szTip), w, _TRUNCATE);
    free(w);
    if (g->tray_added) Shell_NotifyIconW(NIM_MODIFY, &nid);
}
static void restore_window(Gui *g) {
    if (IsIconic(g->hwnd)) ShowWindow(g->hwnd, SW_RESTORE);
    ShowWindow(g->hwnd, SW_SHOW);
    SetForegroundWindow(g->hwnd);
}

static void read_config_from_ui(Gui *g, UserConfig *out) {
    user_config_init(out);
    out->windivert_priority = g->windivert_priority;
    out->relay_port = g->relay_port;
    out->allow_unknown_direct = g->allow_unknown_direct;
    out->auto_start_proxy = g->auto_start_proxy;
    out->dark_theme = g->dark;
    WCHAR *apps_w = get_text_wide(g->apps_edit);
    char *apps_u = wide_to_utf8(apps_w);
    free(apps_w);
    StrList apps = split_lines_clean(apps_u);
    free(apps_u);
    sl_free(&out->apps);
    out->apps = apps;
    WCHAR *socks_w = get_text_wide(g->socks_edit);
    char *socks_u = wide_to_utf8(socks_w);
    free(socks_w);
    char *t = trim_space(socks_u);
    free(socks_u);
    free(out->socks5);
    out->socks5 = t;
    WCHAR *dom_w = get_text_wide(g->domains_edit);
    char *dom_u = wide_to_utf8(dom_w);
    free(dom_w);
    StrList doms = split_lines_clean(dom_u);
    free(dom_u);
    sl_free(&out->domains);
    out->domains = doms;
}

static void refresh_state_ui(Gui *g, const ManagerState *state);

static void do_save(Gui *g) {
    UserConfig cfg;
    char err[2048];
    read_config_from_ui(g, &cfg);
    if (manager_save(g->mgr, &cfg, err, sizeof(err)) != 0) {
        user_config_free(&cfg);
        show_error_box(g, err);
        return;
    }
    user_config_free(&cfg);
    show_info_box(g, "MyAppNet", "配置已保存。代理运行中时，请停止后重新启动以应用更改。");
}

/* Keep native checkbox input, keyboard and accessibility semantics. */
static WNDPROC native_check_proc;
static LRESULT CALLBACK startup_check_proc(HWND h, UINT msg, WPARAM wp, LPARAM lp) {
    Gui *g = (Gui *)GetWindowLongPtrW(GetAncestor(h, GA_ROOT), GWLP_USERDATA);
    if (g && (msg == WM_PAINT || msg == WM_PRINTCLIENT)) {
        PAINTSTRUCT ps;
        HDC dc = msg == WM_PAINT ? BeginPaint(h, &ps) : (HDC)wp;
        int saved = SaveDC(dc);
        RECT r;
        GetClientRect(h, &r);
        FillRect(dc, &r, theme_bg_brush(g));
        bool checked = Button_GetCheck(h) == BST_CHECKED;
        bool enabled = IsWindowEnabled(h) != FALSE;
        int side = wl_int_from_96dpi(14, g->dpi);
        int top = (r.bottom - side) / 2;
        COLORREF muted = g->dark ? RGB(126,139,157) : RGB(135,144,156);
        COLORREF accent = g->dark ? RGB(91,168,255) : RGB(26,111,201);
        COLORREF edge = checked && enabled ? accent : muted;
        HBRUSH fill = CreateSolidBrush(checked ? edge : g->dark ? RGB(51,57,69) : RGB(255,255,255));
        HPEN pen = CreatePen(PS_SOLID, 1, edge);
        SelectObject(dc, fill);
        SelectObject(dc, pen);
        RoundRect(dc, 0, top, side, top + side, 4, 4);
        HPEN tick = NULL;
        if (checked) {
            tick = CreatePen(PS_SOLID, wl_int_from_96dpi(2, g->dpi), g->dark ? RGB(20,30,42) : RGB(255,255,255));
            SelectObject(dc, tick);
            MoveToEx(dc, side / 5, top + side / 2, NULL);
            LineTo(dc, side * 2 / 5, top + side * 3 / 4);
            LineTo(dc, side * 4 / 5, top + side / 4);
        }
        WCHAR label[64];
        GetWindowTextW(h, label, ARRAYSIZE(label));
        SelectObject(dc, g->font_normal);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, !enabled ? muted : g->dark ? RGB(232,234,239) : RGB(29,39,53));
        r.left += side + wl_int_from_96dpi(6, g->dpi);
        DrawTextW(dc, label, -1, &r, DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
        if (GetFocus() == h && !(SendMessageW(h, WM_QUERYUISTATE, 0, 0) & UISF_HIDEFOCUS)) DrawFocusRect(dc, &r);
        RestoreDC(dc, saved);
        DeleteObject(pen);
        DeleteObject(fill);
        if (tick) DeleteObject(tick);
        if (msg == WM_PAINT) EndPaint(h, &ps);
        return 0;
    }
    LRESULT result = CallWindowProcW(native_check_proc, h, msg, wp, lp);
    if (msg == BM_SETCHECK || msg == BM_SETSTATE || msg == WM_ENABLE || msg == WM_SETFOCUS || msg == WM_KILLFOCUS)
        InvalidateRect(h, NULL, FALSE);
    return result;
}

static HWND startup_check(HWND parent, int id, const WCHAR *label, HFONT font, bool checked) {
    HWND h = CreateWindowExW(0, L"BUTTON", label, WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_AUTOCHECKBOX,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    disable_visual_style(h);
    SendMessageW(h, WM_SETFONT, (WPARAM)font, FALSE);
    if (h) native_check_proc = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)startup_check_proc);
    Button_SetCheck(h, checked ? BST_CHECKED : BST_UNCHECKED);
    return h;
}

static void change_startup(Gui *g, int id) {
    char err[2048];
    if (id == ID_LOGON) {
        bool desired = Button_GetCheck(g->logon_check) == BST_CHECKED;
        HRESULT hr = startup_task(&desired, NULL);
        if (FAILED(hr)) {
            Button_SetCheck(g->logon_check, desired ? BST_UNCHECKED : BST_CHECKED);
            snprintf(err, sizeof(err), "无法设置开机自启，请检查 Windows 任务计划程序（0x%08lX）。", (unsigned long)hr);
            show_error_box(g, err);
        }
    } else {
        UserConfig cfg;
        read_config_from_ui(g, &cfg);
        cfg.auto_start_proxy = Button_GetCheck(g->proxy_check) == BST_CHECKED;
        if (manager_save(g->mgr, &cfg, err, sizeof(err)) == 0) g->auto_start_proxy = cfg.auto_start_proxy;
        else {
            Button_SetCheck(g->proxy_check, g->auto_start_proxy ? BST_CHECKED : BST_UNCHECKED);
            show_error_box(g, err);
        }
        user_config_free(&cfg);
    }
}

static void do_start_stop(Gui *g) {
    ManagerState state;
    manager_state(g->mgr, &state);
    ManagerStatus st = state.status;
    manager_state_free(&state);
    if (st == MGR_STARTING || st == MGR_RUNNING) {
        if (!manager_stop(g->mgr))
            show_info_box(g, "提示", "代理当前未运行。");
        return;
    }
    UserConfig cfg;
    char err[2048];
    read_config_from_ui(g, &cfg);
    int rc = manager_start(g->mgr, &cfg, err, sizeof(err));
    user_config_free(&cfg);
    if (rc != 0) {
        show_error_box(g, err);
        return;
    }
    ManagerState now;
    manager_state(g->mgr, &now);
    refresh_state_ui(g, &now);
    manager_state_free(&now);
}

static void do_exit(Gui *g) {
    if (g->exiting) return;
    g->exiting = true;
    /* Stop the proxy first and wait for the engine to finish (connections
     * closed, driver handle released) before closing the window and quitting. */
    char serr[512];
    serr[0] = 0;
    (void)manager_shutdown(g->mgr, -1, serr, sizeof(serr));
    /* Walk defers the close until the current button/menu handler returns;
     * destroying the window synchronously from inside a child's message would
     * leave the child proc running on freed window memory. */
    PostMessageW(g->hwnd, WM_CLOSE, 0, 0);
}

static void do_choose_exe(Gui *g) {
    WCHAR pathbuf[32768];
    pathbuf[0] = 0;
    OPENFILENAMEW ofn;
    memset(&ofn, 0, sizeof(ofn));
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g->hwnd;
    ofn.lpstrFilter = L"应用程序 (*.exe)\0*.exe\0所有文件 (*.*)\0*.*\0";
    ofn.lpstrFile = pathbuf;
    ofn.nMaxFile = ARRAYSIZE(pathbuf);
    ofn.lpstrTitle = L"选择应用程序";
    ofn.Flags = OFN_FILEMUSTEXIST | OFN_HIDEREADONLY;
    if (!GetOpenFileNameW(&ofn)) return;
    WCHAR *cur_w = get_text_wide(g->apps_edit);
    char *cur_u = wide_to_utf8(cur_w);
    free(cur_w);
    char *path_u = wide_to_utf8(pathbuf);
    char *joined = append_line_text(cur_u, path_u);
    free(cur_u);
    free(path_u);
    set_text_utf8(g->apps_edit, joined);
    free(joined);
}

static char *join_logs_utf8(const StrList *logs) {
    StrBuf b; sb_init(&b);
    for (size_t i = 0; i < logs->len; i++) {
        if (i) sb_puts(&b, "\r\n");
        sb_puts(&b, logs->items[i]);
    }
    return sb_finish(&b);
}

/* The tick is not part of the Walk layout tree: the header's FAR-aligned
 * status item absorbs leftover width (SS_RIGHT puts its text at the right
 * edge), so a second FAR item would be pushed away from the text. Place the
 * tick manually just left of the status text instead. */
static void draw_status_badge(Gui *g, HDC dc, RECT area, const WCHAR *label) {
    int saved = SaveDC(dc);
    FillRect(dc, &area, theme_bg_brush(g));
    SelectObject(dc, g->font_status);
    SIZE text = {0};
    GetTextExtentPoint32W(dc, label, (int)wcslen(label), &text);
    int pad = wl_int_from_96dpi(12, g->dpi);
    int icon = wl_int_from_96dpi(28, g->dpi);
    int width = text.cx + icon + 2 * pad;
    RECT box = area;
    if (box.right > width) box.left = box.right - width;
    COLORREF ink = g->status_color;
    if (g->dark) ink = RGB((GetRValue(ink)*2+255)/3, (GetGValue(ink)*2+255)/3, (GetBValue(ink)*2+255)/3);
    COLORREF base = g->dark ? RGB(35,41,51) : RGB(255,255,255);
    COLORREF tint = RGB((GetRValue(base)*9+GetRValue(ink))/10,
                        (GetGValue(base)*9+GetGValue(ink))/10,
                        (GetBValue(base)*9+GetBValue(ink))/10);
    HBRUSH fill = CreateSolidBrush(tint);
    HBRUSH border = CreateSolidBrush(ink);
    FillRect(dc, &box, fill);
    FrameRect(dc, &box, border);
    int inset = wl_int_from_96dpi(3, g->dpi);
    InflateRect(&box, -inset, -inset);
    FrameRect(dc, &box, border);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, ink);
    box.left += pad - inset;
    RECT mark = box;
    mark.right = mark.left + icon;
    SelectObject(dc, g->font_tick);
    DrawTextW(dc, g->status_error ? L"✗" : L"✓", -1, &mark, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    box.left += icon;
    SelectObject(dc, g->font_status);
    DrawTextW(dc, label, -1, &box, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    RestoreDC(dc, saved);
    DeleteObject(fill);
    DeleteObject(border);
}

static void refresh_state_ui(Gui *g, const ManagerState *state) {
    const char *status_str = manager_status_string(state->status);
    char *label = status_label_text(status_str);
    char *full = xasprintf("%s", label);
    free(label);
    COLORREF color = g->dark ? RGB(0x9A, 0xA5, 0xB5) : RGB(0x6B, 0x77, 0x88);
    switch (state->status) {
    case MGR_RUNNING: color = g->dark ? RGB(0x35, 0xC8, 0x7A) : RGB(0x1E, 0x8E, 0x5E); break;
    case MGR_STARTING:
    case MGR_STOPPING: color = g->dark ? RGB(0xE0, 0xA8, 0x3E) : RGB(0xB2, 0x6A, 0x00); break;
    case MGR_ERROR: color = g->dark ? RGB(0xF0, 0x6A, 0x5E) : RGB(0xC0, 0x39, 0x2B); break;
    default: break;
    }
    g->status_color = color;
    g->status_error = state->status == MGR_ERROR;
    if (state->status == MGR_ERROR && state->last_error && *state->last_error) {
        char *loc = localize_desktop_error(state->last_error);
        const char *prefix = "发生错误：";
        const char *rest = loc;
        size_t pl = strlen(prefix);
        if (strncmp(loc, prefix, pl) == 0) rest = loc + pl;
        free(full);
        full = xasprintf("错误 - %s", rest);
        free(loc);
    }
    set_text_utf8(g->status_static, full);
    free(full);
    bool active = state->status == MGR_RUNNING || state->status == MGR_STARTING || state->status == MGR_STOPPING;
    set_text_utf8(g->start_button, active ? "停止代理" : "启动代理");
    if (g->theme_button) set_text_utf8(g->theme_button, g->dark ? "浅色模式" : "深色模式");
    EnableWindow(g->start_button, state->status != MGR_STOPPING);
    InvalidateRect(g->status_static, NULL, TRUE);
    if (g->tray_added) {
        char *lbl = status_label_text(status_str);
        char *tip = xasprintf("MyAppNet - %s", lbl);
        free(lbl);
        tray_set_tip(g, tip);
        free(tip);
    }
}

static void do_toggle_theme(Gui *g) {
    g->dark = !g->dark;
    ManagerState state;
    manager_state(g->mgr, &state);
    state.config.dark_theme = g->dark;
    char serr[512];
    serr[0] = 0;
    (void)manager_save(g->mgr, &state.config, serr, sizeof(serr));
    theme_apply_system_mode(g->dark);
    theme_update_edit_controls(g);
    theme_apply_titlebar(g);
    refresh_state_ui(g, &state);
    manager_state_free(&state);
    RedrawWindow(g->hwnd, NULL, NULL,
                 RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ALLCHILDREN | RDW_UPDATENOW);
}

static void poll_tick(Gui *g) {
    manager_reap_finished(g->mgr);
    ManagerState state;
    manager_state(g->mgr, &state);
    refresh_state_ui(g, &state);
    char *joined = join_logs_utf8(&state.logs);
    WCHAR *joined_w = utf8_to_wide(joined);
    free(joined);
    if (!g->prev_log_text || wcscmp(g->prev_log_text, joined_w) != 0) {
        SetWindowTextW(g->logs_edit, joined_w);
        int len = (int)wcslen(joined_w);
        SendMessageW(g->logs_edit, EM_SETSEL, len, len);
        SendMessageW(g->logs_edit, EM_SCROLLCARET, 0, 0);
        free(g->prev_log_text);
        g->prev_log_text = joined_w;
    } else {
        free(joined_w);
    }
    manager_state_free(&state);
}

/* ---------------- declarative tree (mirrors gui_windows.go) ---------------- */

static void wl_bind(WLItem *item, HWND hwnd) {
    item->hwnd = hwnd;
}

/* Minimum client size imposed by the layout tree (Walk FormBase uses the
 * layout item's MinSize when clamping the declarative Size). */
static WLSize layout_min_client(Gui *g) {
    WLLayoutCtx ctx;
    wl_ctx_init(&ctx, g->dpi, NULL);
    WLSize s = wl_min_size_effective(&ctx, g->layout_root);
    wl_ctx_free(&ctx);
    return s;
}

static WLItem *build_layout_tree(Gui *g) {
    int dpi = g->dpi;
    WLMargins m18 = {18, 8, 18, 12};   /* MainWindow VBox margins */
    WLMargins m12 = {12, 8, 12, 10};
    WLMargins m10 = {10, 6, 10, 10};

    WLItem *root = wl_box(1, m18, 9);
    wl_bind(root, g->root_composite);

    /* header: HBox spacing 10 */
    WLMargins header_margins = {9, 0, 9, 0};
    WLItem *header = wl_box(0, header_margins, 10);
    wl_bind(header, g->header_composite);
    WLItem *iv = wl_imageview(g->app_icon, dpi);
    iv->min_size = wlsize(wl_int_from_96dpi(42, dpi), wl_int_from_96dpi(42, dpi));
    iv->max_size = wlsize(wl_int_from_96dpi(42, dpi), wl_int_from_96dpi(42, dpi));
    wl_bind(iv, g->icon_static);
    wl_item_add(header, iv);
    /* title composite: VBox spacing 1 */
    WLItem *titlebox = wl_box(1, header_margins, 1);
    wl_bind(titlebox, g->title_composite);
    WLItem *title = wl_static(L"MyAppNet", g->font_title, ALIGN_H_NEAR_V_CENTER, dpi);
    wl_bind(title, g->title_static);
    wl_item_add(titlebox, title);
    WLItem *subtitle = wl_static(L"按应用与域名转发 TCP 流量", g->font_normal, ALIGN_H_NEAR_V_CENTER, dpi);
    wl_bind(subtitle, g->subtitle_static);
    wl_item_add(titlebox, subtitle);
    WLItem *credit = wl_static(L"by super1207 · " APP_VERSION, g->font_link, ALIGN_H_NEAR_V_CENTER, dpi);
    wl_bind(credit, g->credit_static);
    wl_item_add(titlebox, credit);
    wl_item_add(header, titlebox);
    WLItem *status = wl_static(L"已停止", g->font_status, ALIGN_H_FAR_V_CENTER, dpi);
    status->ideal_size = wlsize(wl_int_from_96dpi(126, dpi), wl_int_from_96dpi(40, dpi));
    status->min_size = status->min_size_calc = status->ideal_size;
    wl_bind(status, g->status_static);
    wl_item_add(header, status);
    wl_item_add(root, header);

    /* The separator is a Composite without a Layout in the Go tree, so Walk
     * creates no layout item for it: its HWND stays at 0x0 and is excluded
     * from the root VBox entirely (no space, no spacing). */

    /* applications groupbox */
    WLItem *apps_gb = wl_groupbox(L"应用程序", g->font_bold, dpi, m12, 5);
    wl_bind(apps_gb, g->apps_groupbox);
    wl_bind(apps_gb->children_box, g->apps_composite);
    apps_gb->extra_hwnd = g->apps_groupbox_btn;
    {
        WLMargins toolbar = {0};
        WLItem *row = wl_box(0, toolbar, 8);
        wl_bind(row, g->apps_row);
        WLItem *apps_hint = wl_static(L"每行一个程序：填写 exe 文件名或完整路径，按名称精确匹配。",
                                      g->font_bold, ALIGN_H_NEAR_V_CENTER, dpi);
        apps_hint->flags |= LF_GROWABLE_HORZ;
        wl_bind(apps_hint, g->apps_hint_static);
        wl_item_add(row, apps_hint);
        WLItem *choose = wl_button(L"选择程序…", g->font_bold, dpi);
        choose->min_size = wlsize(wl_int_from_96dpi(95, dpi), wl_int_from_96dpi(30, dpi));
        wl_button_measure(choose, g->choose_button);
        choose->max_size.width = wl_int_from_96dpi(104, dpi);
        wl_bind(choose, g->choose_button);
        wl_item_add(row, choose);
        wl_item_add(apps_gb->children_box, row);
        WLItem *apps_edit = wl_textedit(g->apps_edit, g->font_bold, dpi, L"");
        apps_edit->min_size = wlsize(0, wl_int_from_96dpi(70, dpi));
        wl_bind(apps_edit, g->apps_edit);
        wl_item_add(apps_gb->children_box, apps_edit);
    }
    wl_item_add(root, apps_gb);

    /* proxy groupbox */
    WLItem *proxy_gb = wl_groupbox(L"代理服务器", g->font_bold, dpi, m12, 5);
    wl_bind(proxy_gb, g->proxy_groupbox);
    wl_bind(proxy_gb->children_box, g->proxy_composite);
    proxy_gb->extra_hwnd = g->proxy_groupbox_btn;
    {
        WLItem *socks_edit = wl_lineedit(g->socks_edit, g->font_bold, dpi);
        wl_bind(socks_edit, g->socks_edit);
        wl_item_add(proxy_gb->children_box, socks_edit);
    }
    wl_item_add(root, proxy_gb);

    /* domains groupbox */
    WLItem *dom_gb = wl_groupbox(L"目标域名（可选）", g->font_bold, dpi, m12, 5);
    wl_bind(dom_gb, g->domains_groupbox);
    wl_bind(dom_gb->children_box, g->domains_composite);
    dom_gb->extra_hwnd = g->domains_groupbox_btn;
    {
        WLItem *hint = wl_static(L"每行一个域名，例如 api.example.com；*.example.com 仅匹配子域名。留空则全部转发。",
                                 g->font_bold, ALIGN_H_NEAR_V_CENTER, dpi);
        wl_bind(hint, g->domains_hint_static);
        wl_item_add(dom_gb->children_box, hint);
        WLItem *edit = wl_textedit(g->domains_edit, g->font_bold, dpi, L"");
        edit->min_size = wlsize(0, wl_int_from_96dpi(64, dpi));
        wl_bind(edit, g->domains_edit);
        wl_item_add(dom_gb->children_box, edit);
    }
    wl_item_add(root, dom_gb);

    WLMargins action_margins = {9, 3, 9, 3};
    WLItem *buttons = wl_box(0, action_margins, 8);
    wl_bind(buttons, g->buttons_row);
    WLMargins zero = {0};
    WLItem *column = wl_box(1, zero, 2);
    wl_bind(column, g->startup_column);
    HWND checks[] = {g->logon_check, g->proxy_check};
    int column_width = 0;
    for (int i = 0; i < 2; ++i) {
        const WCHAR *label = i ? L"自动启动代理" : L"开机自启";
        WLItem *check = wl_static(label, g->font_normal, ALIGN_H_NEAR_V_CENTER, dpi);
        /* Reserve space for the drawn checkbox, gap and a small text inset. */
        check->ideal_size.width += wl_int_from_96dpi(24, dpi);
        int height = wl_int_from_96dpi(20, dpi);
        if (check->ideal_size.height < height) check->ideal_size.height = height;
        check->min_size = check->min_size_calc = check->ideal_size;
        if (column_width < check->ideal_size.width) column_width = check->ideal_size.width;
        wl_bind(check, checks[i]);
        wl_item_add(column, check);
    }
    column->min_size.width = column->max_size.width = column_width;
    wl_item_add(buttons, column);
    WLItem *save = wl_button(L"保存配置", g->font_bold, dpi);
    save->min_size = wlsize(wl_int_from_96dpi(108, dpi), wl_int_from_96dpi(32, dpi));
    wl_button_measure(save, g->save_button);
    wl_bind(save, g->save_button);
    wl_item_add(buttons, save);
    WLItem *start = wl_button(L"启动代理", g->font_bold, dpi);
    start->min_size = wlsize(wl_int_from_96dpi(108, dpi), wl_int_from_96dpi(32, dpi));
    wl_button_measure(start, g->start_button);
    wl_bind(start, g->start_button);
    wl_item_add(buttons, start);
    WLItem *theme = wl_button(L"深色模式", g->font_bold, dpi);
    theme->min_size = wlsize(wl_int_from_96dpi(108, dpi), wl_int_from_96dpi(32, dpi));
    wl_button_measure(theme, g->theme_button);
    wl_bind(theme, g->theme_button);
    wl_item_add(buttons, theme);
    wl_item_add(root, buttons);

    /* logs groupbox: VBox with default spacing 6 */
    WLItem *logs_gb = wl_groupbox(L"运行日志", g->font_bold, dpi, m10, 6);
    wl_bind(logs_gb, g->logs_groupbox);
    wl_bind(logs_gb->children_box, g->logs_composite);
    logs_gb->extra_hwnd = g->logs_groupbox_btn;
    {
        WLItem *logs_edit = wl_textedit(g->logs_edit, g->font_bold, dpi, L"");
        logs_edit->min_size = wlsize(0, wl_int_from_96dpi(140, dpi));
        wl_bind(logs_edit, g->logs_edit);
        wl_item_add(logs_gb->children_box, logs_edit);
    }
    wl_item_add(root, logs_gb);

    /* config path label: measure the actual text set on the control */
    WCHAR cfg_text[1024];
    cfg_text[0] = 0;
    if (g->config_static) GetWindowTextW(g->config_static, cfg_text, ARRAYSIZE(cfg_text));
    WLItem *cfg = wl_static(cfg_text, g->font_small, ALIGN_H_NEAR_V_CENTER, dpi);
    wl_bind(cfg, g->config_static);
    wl_item_add(root, cfg);

    return root;
}

static void do_layout(Gui *g) {
    RECT rc;
    GetClientRect(g->hwnd, &rc);
    WLSize size = wlsize(rc.right - rc.left, rc.bottom - rc.top);
    /* Walk's clientComposite fills the whole client area; the root layout item
     * positions it at (0,0) with the client size. */
    SetWindowPos(g->root_composite, NULL, 0, 0, size.width, size.height,
                 SWP_NOZORDER | SWP_NOACTIVATE);
    HDC hdc = GetDC(g->hwnd);
    WLLayoutCtx ctx;
    wl_ctx_init(&ctx, g->dpi, hdc);
    wl_layout_tree(g->layout_root, size, &ctx);
    wl_apply(g->layout_root);
    wl_ctx_free(&ctx);
    if (hdc) ReleaseDC(g->hwnd, hdc);
}

static LRESULT CALLBACK window_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    Gui *g = (Gui *)GetWindowLongPtrW(hwnd, GWLP_USERDATA);
    switch (msg) {
    case WM_CREATE: {
        CREATESTRUCTW *cs = (CREATESTRUCTW *)lp;
        g = (Gui *)cs->lpCreateParams;
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, (LONG_PTR)g);
        g->hwnd = hwnd;
        theme_apply_titlebar(g);
        return 0;
    }
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mmi = (MINMAXINFO *)lp;
        if (g) {
            /* Walk MinSize{720,760} is the outer window size in 96dpi units;
             * the layout's minimum client size can raise it further. */
            int minw = MulDiv(720, g->dpi, 96);
            int minh = MulDiv(760, g->dpi, 96);
            if (g->layout_root) {
                WLSize c = layout_min_client(g);
                RECT r = {0, 0, c.width, c.height};
                AdjustWindowRectEx(&r, (DWORD)GetWindowLongPtrW(hwnd, GWL_STYLE), FALSE,
                                   (DWORD)GetWindowLongPtrW(hwnd, GWL_EXSTYLE));
                if (r.right - r.left > minw) minw = r.right - r.left;
                if (r.bottom - r.top > minh) minh = r.bottom - r.top;
            }
            mmi->ptMinTrackSize.x = minw;
            mmi->ptMinTrackSize.y = minh;
        }
        return 0;
    }
    case WM_ACTIVATE:
        if (g) {
            /* Walk remembers the focused widget when the form deactivates and
             * restores it when the form is activated again. */
            switch (LOWORD(wp)) {
            case WA_ACTIVE:
            case WA_CLICKACTIVE:
                if (g->prev_focus && IsWindow(g->prev_focus))
                    SetFocus(g->prev_focus);
                break;
            case WA_INACTIVE:
                g->prev_focus = GetFocus();
                break;
            }
        }
        return 0;
    case WM_SIZE:
        if (g && wp != SIZE_MINIMIZED && g->layout_root) do_layout(g);
        return 0;
    case WM_ERASEBKGND:
        if (g && theme_bg_brush(g)) {
            RECT rc;
            GetClientRect(hwnd, &rc);
            FillRect((HDC)wp, &rc, theme_bg_brush(g));
            return 1;
        }
        break;
    case WM_CTLCOLORSTATIC: {
        if (!g) return (LRESULT)GetStockObject(NULL_BRUSH);
        HDC hdc = (HDC)wp;
        HWND ctrl = (HWND)lp;
        int id = GetDlgCtrlID(ctrl);
        /* Read-only edits receive WM_CTLCOLORSTATIC. Walk keeps the system
         * COLOR_BTNFACE background for them (logs pane), unlike labels. */
        WCHAR cls[16];
        GetClassNameW(ctrl, cls, ARRAYSIZE(cls));
        if (lstrcmpiW(cls, L"Edit") == 0) {
            if (g->dark) {
                SetBkColor(hdc, EDIT_DARK_BACKGROUND);
                SetTextColor(hdc, RGB(0xE8, 0xEA, 0xEF));
                return (LRESULT)g->surface_dark;
            }
            SetBkColor(hdc, GetSysColor(COLOR_BTNFACE));
            return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
        }
        SetBkMode(hdc, TRANSPARENT);
        if (id == IDC_STATUS_STATIC || id == IDC_STATUS_TICK_STATIC) SetTextColor(hdc, g->status_color);
        else if (id == IDC_TITLE_STATIC)
            SetTextColor(hdc, g->dark ? RGB(0xEE, 0xF1, 0xF5) : RGB(0x1D, 0x27, 0x35));
        else if (id == IDC_CREDIT_STATIC)
            SetTextColor(hdc, g->dark ? RGB(0x5B, 0xA8, 0xFF) : RGB(0x1A, 0x6F, 0xC9));
        else if (id == IDC_CONFIG_STATIC)
            SetTextColor(hdc, g->dark ? RGB(0xA8, 0xB3, 0xC5) : RGB(0x8A, 0x96, 0xA6));
        else if (id == IDC_SUBTITLE_STATIC || id == IDC_APPS_HINT_STATIC ||
                 id == IDC_DOMAINS_HINT_STATIC)
            SetTextColor(hdc, g->dark ? RGB(0x9A, 0xA5, 0xB5) : RGB(0x76, 0x83, 0x95));
        else SetTextColor(hdc, g->dark ? RGB(0xE8, 0xEA, 0xEF) : RGB(0, 0, 0));
        return (LRESULT)theme_bg_brush(g);
    }
    case WM_DRAWITEM: {
        if (!g) break;
        DRAWITEMSTRUCT *dis = (DRAWITEMSTRUCT *)lp;
        if (dis->CtlType != ODT_BUTTON && dis->CtlType != ODT_STATIC) break;
        HWND ctrl = dis->hwndItem;
        HDC hdc = dis->hDC;
        RECT rc = dis->rcItem;
        HFONT f = (HFONT)SendMessageW(ctrl, WM_GETFONT, 0, 0);
        HGDIOBJ oldf = f ? SelectObject(hdc, f) : NULL;
        WCHAR buf[128];
        buf[0] = 0;
        GetWindowTextW(ctrl, buf, ARRAYSIZE(buf));
        SetBkMode(hdc, TRANSPARENT);
        if (ctrl == g->status_static) {
            draw_status_badge(g, hdc, rc, buf);
        } else if (dis->CtlType == ODT_STATIC && dis->CtlID == 1) {
            HBRUSH bg = theme_bg_brush(g);
            SIZE ts = {0, 0};
            if (buf[0]) GetTextExtentPoint32W(hdc, buf, (int)wcslen(buf), &ts);
            RECT fr = rc;
            fr.top += ts.cy / 2;
            HBRUSH border = CreateSolidBrush(g->dark ? RGB(0x4A, 0x52, 0x61) : RGB(0xB5, 0xB5, 0xB5));
            FrameRect(hdc, &fr, border);
            DeleteObject(border);
            RECT tr = {rc.left + 8, rc.top, rc.left + 8 + ts.cx + 4, rc.top + ts.cy};
            FillRect(hdc, &tr, bg);
            SetTextColor(hdc, g->dark ? RGB(0xE8, 0xEA, 0xEF) : RGB(0, 0, 0));
            DrawTextW(hdc, buf, -1, &tr, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
        } else {
            HBRUSH facebr = g->dark ? g->btn_dark : GetSysColorBrush(COLOR_BTNFACE);
            COLORREF textc = g->dark ? RGB(0xE8, 0xEA, 0xEF) : GetSysColor(COLOR_BTNTEXT);
            if (dis->itemState & ODS_DISABLED)
                textc = g->dark ? RGB(0x77, 0x82, 0x90) : GetSysColor(COLOR_GRAYTEXT);
            FillRect(hdc, &rc, facebr);
            HBRUSH border = CreateSolidBrush(g->dark ? RGB(0x4A, 0x52, 0x61) : RGB(0xAD, 0xAD, 0xAD));
            FrameRect(hdc, &rc, border);
            DeleteObject(border);
            RECT tr = rc;
            if (dis->itemState & ODS_SELECTED) OffsetRect(&tr, 1, 1);
            SetTextColor(hdc, textc);
            DrawTextW(hdc, buf, -1, &tr, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            if (dis->itemState & ODS_FOCUS) {
                RECT fr2 = rc;
                InflateRect(&fr2, -3, -3);
                DrawFocusRect(hdc, &fr2);
            }
        }
        if (oldf) SelectObject(hdc, oldf);
        return TRUE;
    }
    case WM_CTLCOLORBTN:
        if (g) {
            /* Walk widgets default to a nil background; for push buttons the
             * control then uses the system button face for the area around
             * the themed face (top/bottom 2-3 px). Match that exactly. */
            HDC hdc = (HDC)wp;
            if (g->dark) {
                SetBkColor(hdc, RGB(0x33, 0x39, 0x45));
                SetTextColor(hdc, RGB(0xE8, 0xEA, 0xEF));
                return (LRESULT)g->btn_dark;
            }
            SetBkColor(hdc, GetSysColor(COLOR_BTNFACE));
            return (LRESULT)GetSysColorBrush(COLOR_BTNFACE);
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    case WM_CTLCOLOREDIT:
        if (g) {
            if (g->dark) {
                HDC hdc = (HDC)wp;
                SetBkColor(hdc, EDIT_DARK_BACKGROUND);
                SetTextColor(hdc, RGB(0xE8, 0xEA, 0xEF));
                return (LRESULT)g->surface_dark;
            }
            return (LRESULT)GetStockObject(WHITE_BRUSH);
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    case WM_COMMAND: {
        if (!g) break;
        int id = LOWORD(wp);
        if (HIWORD(wp) == EN_CHANGE && lp) update_edit_scrollbars((HWND)lp);
        else if (id == ID_LOGON || id == ID_AUTO_PROXY) {
            if (HIWORD(wp) == BN_CLICKED) change_startup(g, id);
        }
        else if (id == IDC_SAVE_BUTTON) do_save(g);
        else if (id == IDC_START_BUTTON) do_start_stop(g);
        else if (id == IDC_CHOOSE_EXE) do_choose_exe(g);
        else if (id == IDC_THEME_BUTTON) do_toggle_theme(g);
        else if (id == ID_TRAY_THEME) do_toggle_theme(g);
        else if (id == IDC_CREDIT_STATIC && HIWORD(wp) == STN_CLICKED)
            ShellExecuteW(g->hwnd, L"open", L"https://github.com/super1207/myappnetc", NULL, NULL, SW_SHOWNORMAL);
        else if (id == ID_TRAY_OPEN) restore_window(g);
        else if (id == ID_TRAY_TOGGLE) do_start_stop(g);
        else if (id == ID_TRAY_EXIT) do_exit(g);
        return 0;
    }
    case WM_TIMER:
        if (g) poll_tick(g);
        return 0;
    case WM_TRAYICON: {
        if (!g) break;
        UINT mouse = (UINT)LOWORD(lp);
        if (mouse == WM_LBUTTONUP) {
            restore_window(g);
        } else if (mouse == WM_RBUTTONUP) {
            HMENU menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, ID_TRAY_OPEN, L"打开主窗口");
            ManagerState state;
            manager_state(g->mgr, &state);
            const char *toggle = (state.status == MGR_RUNNING || state.status == MGR_STARTING)
                                     ? "停止代理" : "启动代理";
            manager_state_free(&state);
            WCHAR *tw = utf8_to_wide(toggle);
            AppendMenuW(menu, MF_STRING, ID_TRAY_TOGGLE, tw);
            free(tw);
            AppendMenuW(menu, MF_STRING, ID_TRAY_THEME, g->dark ? L"浅色模式" : L"深色模式");
            AppendMenuW(menu, MF_STRING, ID_TRAY_EXIT, L"退出");
            POINT pt;
            GetCursorPos(&pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(menu, TPM_RIGHTBUTTON, pt.x, pt.y, 0, hwnd, NULL);
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
        }
        return 0;
    }
    case WM_CLOSE:
        if (g && !g->exiting) {
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        break;
    case WM_DESTROY:
        if (g) {
            KillTimer(hwnd, 1);
            if (g->tray_added) {
                NOTIFYICONDATAW nid;
                memset(&nid, 0, sizeof(nid));
                nid.cbSize = sizeof(nid);
                nid.hWnd = hwnd;
                nid.uID = 1;
                Shell_NotifyIconW(NIM_DELETE, &nid);
                g->tray_added = false;
            }
        }
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static char *join_strlist_utf8(const StrList *l) {
    StrBuf b; sb_init(&b);
    for (size_t i = 0; i < l->len; i++) {
        if (i) sb_puts(&b, "\r\n");
        sb_puts(&b, l->items[i]);
    }
    return sb_finish(&b);
}
static void set_edit_from_list(HWND h, const StrList *l) {
    char *j = join_strlist_utf8(l);
    set_text_utf8(h, j);
    free(j);
}

static bool create_controls(Gui *g, const ManagerState *initial, char *err, size_t errlen) {
    (void)err; (void)errlen;
    g->root_composite = make_container(g->hwnd, IDC_ROOT_COMPOSITE);
    g->header_composite = make_container(g->root_composite, IDC_HEADER_COMPOSITE);
    g->title_composite = make_container(g->header_composite, IDC_TITLE_COMPOSITE);
    g->icon_static = CreateWindowExW(0, L"MyAppNetIconView", L"",
                                     WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS,
                                     0, 0, 0, 0, g->header_composite,
                                     (HMENU)(INT_PTR)IDC_ICON_STATIC, g_hInstance, g);
    g->title_static = make_static(g->title_composite, IDC_TITLE_STATIC, L"MyAppNet", g->font_title, 0);
    g->subtitle_static = make_static(g->title_composite, IDC_SUBTITLE_STATIC, L"按应用与域名转发 TCP 流量", g->font_normal, 0);
    g->credit_static = make_static(g->title_composite, IDC_CREDIT_STATIC, L"by super1207 · " APP_VERSION, g->font_link, 0);
    g->status_static = make_static(g->header_composite, IDC_STATUS_STATIC, L"已停止", g->font_status, SS_OWNERDRAW);
    g->separator = make_container(g->root_composite, IDC_SEPARATOR);

    g->apps_groupbox = make_groupbox(g->root_composite, IDC_APPS_GROUPBOX, L"应用程序", g->font_bold, &g->apps_groupbox_btn);
    g->apps_composite = make_container(g->apps_groupbox, IDC_APPS_COMPOSITE);
    /* Walk's GroupBox font is inherited by all descendants that don't
     * declare their own font, so its labels/edits/buttons are bold. */
    g->apps_row = make_container(g->apps_composite, IDC_APPS_ROW);
    g->apps_hint_static = make_static(g->apps_row, IDC_APPS_HINT_STATIC,
        L"每行一个程序：填写 exe 文件名或完整路径，按名称精确匹配。", g->font_bold, 0);
    g->apps_edit = make_edit(g->apps_composite, IDC_APPS_EDIT, g->font_bold,
                             ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL, WS_EX_CLIENTEDGE);
    g->choose_button = make_button(g->apps_row, IDC_CHOOSE_EXE, L"选择程序…", g->font_bold);
    set_edit_from_list(g->apps_edit, &initial->config.apps);

    g->proxy_groupbox = make_groupbox(g->root_composite, IDC_PROXY_GROUPBOX, L"代理服务器", g->font_bold, &g->proxy_groupbox_btn);
    g->proxy_composite = make_container(g->proxy_groupbox, IDC_PROXY_COMPOSITE);
    g->socks_edit = make_edit(g->proxy_composite, IDC_SOCKS_EDIT, g->font_bold, ES_AUTOHSCROLL, WS_EX_CLIENTEDGE);
    SendMessageW(g->socks_edit, EM_SETCUEBANNER, TRUE, (LPARAM)L"127.0.0.1:7890");
    set_text_utf8(g->socks_edit, initial->config.socks5);

    g->domains_groupbox = make_groupbox(g->root_composite, IDC_DOMAINS_GROUPBOX, L"目标域名（可选）", g->font_bold, &g->domains_groupbox_btn);
    g->domains_composite = make_container(g->domains_groupbox, IDC_DOMAINS_COMPOSITE);
    g->domains_hint_static = make_static(g->domains_composite, IDC_DOMAINS_HINT_STATIC,
        L"每行一个域名，例如 api.example.com；*.example.com 仅匹配子域名。留空则全部转发。", g->font_bold, 0);
    g->domains_edit = make_edit(g->domains_composite, IDC_DOMAINS_EDIT, g->font_bold,
                                ES_MULTILINE | ES_WANTRETURN | ES_AUTOVSCROLL, WS_EX_CLIENTEDGE);
    set_edit_from_list(g->domains_edit, &initial->config.domains);

    g->buttons_row = make_container(g->root_composite, IDC_BUTTONS_ROW);
    g->save_button = make_button(g->buttons_row, IDC_SAVE_BUTTON, L"保存配置", g->font_bold);
    g->start_button = make_button(g->buttons_row, IDC_START_BUTTON, L"启动代理", g->font_bold);
    g->startup_column = make_container(g->buttons_row, IDC_STARTUP_COLUMN);
    bool logon = false;
    HRESULT hr = startup_task(NULL, &logon);
    g->logon_check = startup_check(g->startup_column, ID_LOGON, L"开机自启", g->font_normal, logon);
    g->proxy_check = startup_check(g->startup_column, ID_AUTO_PROXY, L"自动启动代理", g->font_normal, g->auto_start_proxy);
    if (FAILED(hr)) EnableWindow(g->logon_check, FALSE);
    g->theme_button = make_button(g->buttons_row, IDC_THEME_BUTTON, L"深色模式", g->font_bold);

    g->logs_groupbox = make_groupbox(g->root_composite, IDC_LOGS_GROUPBOX, L"运行日志", g->font_bold, &g->logs_groupbox_btn);
    g->logs_composite = make_container(g->logs_groupbox, IDC_LOGS_COMPOSITE);
    g->logs_edit = make_edit(g->logs_composite, IDC_LOGS_EDIT, g->font_bold,
                             ES_MULTILINE | ES_READONLY | ES_WANTRETURN | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                             WS_EX_CLIENTEDGE);

    g->config_static = make_static(g->root_composite, IDC_CONFIG_STATIC, L"", g->font_small, 0);
    {
        char *label = xasprintf("配置文件：%s", initial->config_path);
        set_text_utf8(g->config_static, label);
        free(label);
    }
    /* New child windows are inserted at the bottom of the Z order, so the
     * groupbox frame buttons (created before the inner composites) end up on
     * top and hide everything inside the groups. Push them below now that
     * the whole tree exists. */
    {
        HWND frames[] = {g->apps_groupbox_btn, g->proxy_groupbox_btn,
                         g->domains_groupbox_btn, g->logs_groupbox_btn};
        for (size_t i = 0; i < ARRAYSIZE(frames); i++) {
            if (frames[i])
                SetWindowPos(frames[i], HWND_BOTTOM, 0, 0, 0, 0,
                             SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
        }
    }
    return true;
}

/* Walk implements Tab/Shift+Tab focus traversal itself, following the widget
 * creation order. Do the same instead of IsDialogMessage, whose order is the
 * (reversed) Z order. */
static void gui_cycle_focus(Gui *g, bool backward) {
    HWND order[] = {g->apps_edit, g->choose_button, g->socks_edit,
                    g->domains_edit, g->logon_check, g->proxy_check, g->save_button,
                    g->start_button, g->theme_button, g->logs_edit};
    int n = (int)ARRAYSIZE(order);
    HWND focus = GetFocus();
    int idx = -1;
    for (int i = 0; i < n; i++) {
        if (order[i] == focus) { idx = i; break; }
    }
    if (idx < 0) {
        SetFocus(order[backward ? n - 1 : 0]);
        return;
    }
    do { idx = (idx + (backward ? n - 1 : 1)) % n; } while (!IsWindowEnabled(order[idx]));
    SetFocus(order[idx]);
}

/* Walk derives the small/large Form icons by drawing the 96-DPI (256px) icon
 * onto a transparent 32-bpp DIB with DrawIconEx and wrapping the result with
 * CreateIconIndirect. Its Canvas sets HALFTONE and marks untouched pixels
 * with alpha = 1, which postProcess() later turns back into 0 (drawn pixels
 * with alpha 0 become 255). Reproduce all of it so WM_SETICON receives the
 * same pixels as the Go build. */
static HICON make_walk_icon(HICON src, int cx, int cy) {
    if (!src || cx <= 0 || cy <= 0) return NULL;
    BITMAPINFO bi;
    memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = cx;
    bi.bmiHeader.biHeight = cy;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    bi.bmiHeader.biSizeImage = (DWORD)(cx * cy * 4);

    void *bits = NULL;
    HDC screen = GetDC(NULL);
    HBITMAP color = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (screen) ReleaseDC(NULL, screen);
    if (!color || !bits) {
        if (color) DeleteObject(color);
        return NULL;
    }
    memset(bits, 0, (size_t)cx * (size_t)cy * 4);
    for (int i = 0; i < cx * cy; i++)
        ((BYTE *)bits)[i * 4 + 3] = 1;

    HDC mem = CreateCompatibleDC(NULL);
    HGDIOBJ old = NULL;
    if (mem) {
        old = SelectObject(mem, color);
        SetBkMode(mem, TRANSPARENT);
        SetStretchBltMode(mem, HALFTONE);
        SetBrushOrgEx(mem, 0, 0, NULL);
        DrawIconEx(mem, 0, 0, src, cx, cy, 0, NULL, DI_NORMAL);
        GdiFlush();
        SelectObject(mem, old);
        DeleteDC(mem);
    } else {
        DeleteObject(color);
        return NULL;
    }

    BYTE *px = (BYTE *)bits;
    for (int i = 0; i < cx * cy; i++) {
        if (px[i * 4 + 3] == 0x00)
            px[i * 4 + 3] = 0xFF;
        else if (px[i * 4 + 3] == 0x01)
            px[i * 4 + 3] = 0x00;
    }

    HBITMAP mask = CreateBitmap(cx, cy, 1, 1, NULL);
    ICONINFO ii;
    memset(&ii, 0, sizeof(ii));
    ii.fIcon = TRUE;
    ii.hbmMask = mask;
    ii.hbmColor = color;
    HICON icon = CreateIconIndirect(&ii);
    if (mask) DeleteObject(mask);
    DeleteObject(color);
    return icon;
}

int run_desktop(Manager *mgr, bool tray_start, char *err, size_t errlen) {
    Gui g;
    memset(&g, 0, sizeof(g));
    g.mgr = mgr;
    g.status_color = RGB(0x6B, 0x77, 0x88);
    g.dpi = 96;
    g.app_icon_large = (HICON)LoadImageW(g_hInstance, MAKEINTRESOURCEW(IDI_APPICON_RES), IMAGE_ICON,
                                         256, 256, LR_DEFAULTCOLOR);
    if (!g.app_icon_large)
        g.app_icon_large = (HICON)LoadImageW(g_hInstance, MAKEINTRESOURCEW(IDI_APPICON_RES),
                                             IMAGE_ICON, 32, 32, LR_DEFAULTCOLOR);
    if (g.app_icon_large) {
        g.app_icon = make_walk_icon(g.app_icon_large, GetSystemMetrics(SM_CXICON),
                                    GetSystemMetrics(SM_CYICON));
        g.app_icon_small = make_walk_icon(g.app_icon_large,
                                          GetSystemMetrics(SM_CXSMICON),
                                          GetSystemMetrics(SM_CYSMICON));
    }
    if (!g.app_icon) g.app_icon = g.app_icon_large;
    if (!g.app_icon_small) g.app_icon_small = g.app_icon;
    if (!g.app_icon) {
        HICON fallback = LoadIconW(NULL, (LPCWSTR)(ULONG_PTR)IDI_APPLICATION);
        if (!fallback) {
            set_err_win32(err, errlen, "加载程序图标失败：", GetLastError());
            return -1;
        }
        g.app_icon = fallback;
        g.app_icon_large = fallback;
        g.app_icon_small = fallback;
    }
    ManagerState initial;
    manager_state(mgr, &initial);
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = window_proc;
    wc.hInstance = g_hInstance;
    wc.hIcon = g.app_icon;
    wc.hIconSm = g.app_icon_small;
    wc.hCursor = LoadCursorW(NULL, (LPCWSTR)(ULONG_PTR)IDC_ARROW);
    wc.lpszClassName = L"MyAppNetMainWindow";
    wc.style = CS_HREDRAW | CS_VREDRAW;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        set_err_win32(err, errlen, "创建 MyAppNet 窗口失败：", GetLastError());
        manager_state_free(&initial);
        return -1;
    }
    WNDCLASSEXW ivc;
    memset(&ivc, 0, sizeof(ivc));
    ivc.cbSize = sizeof(ivc);
    ivc.lpfnWndProc = icon_view_proc;
    ivc.hInstance = g_hInstance;
    ivc.hCursor = LoadCursorW(NULL, (LPCWSTR)(ULONG_PTR)IDC_ARROW);
    ivc.lpszClassName = L"MyAppNetIconView";
    if (!RegisterClassExW(&ivc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        set_err_win32(err, errlen, "创建程序图标视图失败：", GetLastError());
        manager_state_free(&initial);
        return -1;
    }
    HDC screen = GetDC(NULL);
    int screen_dpi = screen ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
    if (screen) ReleaseDC(NULL, screen);
    g.dpi = screen_dpi > 0 ? screen_dpi : 96;
    g.font_normal = make_font(L"Microsoft YaHei UI", 9, false, g.dpi);
    g.font_bold = make_font(L"Microsoft YaHei UI", 9, true, g.dpi);
    g.font_title = make_font(L"Microsoft YaHei UI", 16, true, g.dpi);
    g.font_small = make_font(L"Microsoft YaHei UI", 8, false, g.dpi);
    g.font_status = make_font(L"Microsoft YaHei UI", 10, true, g.dpi);
    g.font_tick = make_font(L"Microsoft YaHei UI", 20, true, g.dpi);
    g.font_link = g.font_small;
    {
        LOGFONTW lf;
        if (g.font_small && GetObjectW(g.font_small, sizeof(lf), &lf)) {
            lf.lfUnderline = TRUE;
            HFONT link = CreateFontIndirectW(&lf);
            if (link) g.font_link = link;
        }
    }
    g.bg_light = CreateSolidBrush(RGB(0xF4, 0xF6, 0xFA));
    g.bg_dark = CreateSolidBrush(RGB(0x1E, 0x22, 0x28));
    g.surface_dark = CreateSolidBrush(EDIT_DARK_BACKGROUND);
    g.btn_dark = CreateSolidBrush(RGB(0x33, 0x39, 0x45));
    g.windivert_priority = initial.config.windivert_priority;
    g.relay_port = initial.config.relay_port;
    g.allow_unknown_direct = initial.config.allow_unknown_direct;
    g.auto_start_proxy = initial.config.auto_start_proxy;
    g.dark = initial.config.dark_theme;
    theme_apply_system_mode(g.dark);
    DWORD win_style = WS_OVERLAPPEDWINDOW | WS_CLIPSIBLINGS;
    DWORD win_exstyle = WS_EX_CONTROLPARENT;
    /* Walk's declarative Size is the *outer* window size. The layout's
     * minimum client size is applied after the controls are created. */
    int win_w = MulDiv(780, g.dpi, 96);
    int win_h = MulDiv(860, g.dpi, 96);
    RECT work = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)};
    SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    int win_x = work.left + ((work.right - work.left) - win_w) / 2;
    int win_y = work.top + ((work.bottom - work.top) - win_h) / 2;
    if (win_x < work.left) win_x = work.left;
    if (win_y < work.top) win_y = work.top;
    HWND hwnd = CreateWindowExW(win_exstyle, L"MyAppNetMainWindow", L"MyAppNet - 应用代理",
                                win_style, win_x, win_y, win_w, win_h,
                                NULL, NULL, g_hInstance, &g);
    if (!hwnd) {
        set_err_win32(err, errlen, "创建 MyAppNet 窗口失败：", GetLastError());
        manager_state_free(&initial);
        return -1;
    }
    g.hwnd = hwnd;
    /* Walk applies the Form.Icon property after creation via WM_SETICON. */
    SendMessageW(hwnd, WM_SETICON, ICON_SMALL, (LPARAM)g.app_icon_small);
    SendMessageW(hwnd, WM_SETICON, ICON_BIG, (LPARAM)g.app_icon);
    if (!create_controls(&g, &initial, err, errlen)) {
        manager_state_free(&initial);
        DestroyWindow(hwnd);
        MSG m;
        while (GetMessageW(&m, NULL, 0, 0)) { TranslateMessage(&m); DispatchMessageW(&m); }
        return -1;
    }
    g.layout_root = build_layout_tree(&g);
    /* FormBase.SetBoundsPixels: raise the outer size to the layout minimum. */
    {
        WLSize mc = layout_min_client(&g);
        RECT r = {0, 0, mc.width, mc.height};
        AdjustWindowRectEx(&r, win_style, FALSE, win_exstyle);
        int min_outer_w = r.right - r.left;
        int min_outer_h = r.bottom - r.top;
        int w = win_w, h = win_h;
        if (w < min_outer_w) w = min_outer_w;
        if (h < min_outer_h) h = min_outer_h;
        if (w != win_w || h != win_h)
            SetWindowPos(hwnd, NULL, 0, 0, w, h, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
    }
    do_layout(&g);

    g.tray_icon = (HICON)LoadImageW(g_hInstance, MAKEINTRESOURCEW(IDI_APPICON_RES), IMAGE_ICON,
                                    MulDiv(16, g.dpi, 96), MulDiv(16, g.dpi, 96), LR_DEFAULTCOLOR);
    if (!g.tray_icon) g.tray_icon = g.app_icon;
    {
        NOTIFYICONDATAW nid;
        memset(&nid, 0, sizeof(nid));
        nid.cbSize = sizeof(nid);
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAYICON;
        nid.hIcon = g.tray_icon;
        wcscpy_s(nid.szTip, ARRAYSIZE(nid.szTip), L"MyAppNet - 应用代理");
        if (!Shell_NotifyIconW(NIM_ADD, &nid)) {
            set_err_win32(err, errlen, "创建托盘图标失败：", GetLastError());
            manager_state_free(&initial);
            DestroyWindow(hwnd);
            MSG m;
            while (GetMessageW(&m, NULL, 0, 0)) { TranslateMessage(&m); DispatchMessageW(&m); }
            return -1;
        }
        g.tray_added = true;
        nid.uVersion = NOTIFYICON_VERSION;
        Shell_NotifyIconW(NIM_SETVERSION, &nid);
    }
    refresh_state_ui(&g, &initial);
    manager_state_free(&initial);
    if (!tray_start) {
        ShowWindow(hwnd, SW_SHOW);
        UpdateWindow(hwnd);
    }
    do_layout(&g);
    /* Walk leaves initial focus to the first tab stop, which is the apps
     * edit (the Z-order default would pick the last created button). */
    if (!tray_start) SetFocus(g.apps_edit);
    SetTimer(hwnd, 1, 400, NULL);
    if (g.auto_start_proxy) do_start_stop(&g);
    poll_tick(&g);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        if (msg.message == WM_KEYDOWN && msg.wParam == VK_TAB &&
            GetAncestor(msg.hwnd, GA_ROOT) == hwnd) {
            gui_cycle_focus(&g, (GetKeyState(VK_SHIFT) & 0x8000) != 0);
            continue;
        }
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    manager_reap_finished(mgr);
    char serr[1024];
    serr[0] = 0;
    int rc = manager_shutdown(mgr, 15000, serr, sizeof(serr));
    if (g.layout_root) wl_item_free(g.layout_root);
    if (g.font_normal) DeleteObject(g.font_normal);
    if (g.font_bold) DeleteObject(g.font_bold);
    if (g.font_title) DeleteObject(g.font_title);
    if (g.font_small) DeleteObject(g.font_small);
    if (g.font_status) DeleteObject(g.font_status);
    if (g.font_tick) DeleteObject(g.font_tick);
    if (g.font_link && g.font_link != g.font_small) DeleteObject(g.font_link);
    if (g.bg_light) DeleteObject(g.bg_light);
    if (g.bg_dark) DeleteObject(g.bg_dark);
    if (g.surface_dark) DeleteObject(g.surface_dark);
    if (g.btn_dark) DeleteObject(g.btn_dark);
    if (g.app_icon_small && g.app_icon_small != g.app_icon &&
        g.app_icon_small != g.app_icon_large)
        DestroyIcon(g.app_icon_small);
    if (g.app_icon && g.app_icon != g.app_icon_large)
        DestroyIcon(g.app_icon);
    if (g.app_icon_large) DestroyIcon(g.app_icon_large);
    free(g.prev_log_text);
    if (rc != 0) {
        set_err(err, errlen, "停止代理超时：%s", serr);
        return -1;
    }
    return 0;
}
