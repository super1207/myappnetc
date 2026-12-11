#include "gui.h"
#include "config.h"
#include "walklayout.h"
#include <string.h>
#include <stdio.h>
#include <shellapi.h>
#include <commdlg.h>
#include <windowsx.h>

#ifndef EM_SETCUEBANNER
#define EM_SETCUEBANNER 0x1501
#endif

extern HINSTANCE g_hInstance;

#define IDI_APPICON_RES 1
#define APP_VERSION L"v1.0.0"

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
    {"administrator rights required", "需要管理员权限：请运行 start-admin.cmd，在 UAC 提示中允许后再启动代理。"},
    {"access is denied", "访问被拒绝，请通过管理员启动脚本运行 MyAppNet。"},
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
    HWND hwnd;
    /* real controls */
    HWND status_static;
    HWND status_tick_static;
    HWND apps_edit;
    HWND socks_edit;
    HWND domains_edit;
    HWND logs_edit;
    HWND start_button;
    HWND choose_button;
    HWND save_button;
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

/* Undocumented uxtheme dark-mode APIs (ordinals 135/136/137): make themed
 * parts we do not owner-draw (edit scrollbars, client edges) follow the
 * app theme. No-op on systems without them. */
static void theme_apply_system_mode(bool dark) {
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    if (!ux) return;
    typedef void (WINAPI *SetPreferredAppModeFn)(int);
    typedef void (WINAPI *FlushFn)(void);
    SetPreferredAppModeFn set_mode =
        (SetPreferredAppModeFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)135);
    FlushFn refresh = (FlushFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)136);
    FlushFn flush = (FlushFn)GetProcAddress(ux, (LPCSTR)(INT_PTR)137);
    if (set_mode) set_mode(dark ? 2 /* ForceDark */ : 3 /* ForceLight */);
    if (flush) flush();
    if (refresh) refresh();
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

static HWND make_button(HWND parent, int id, const WCHAR *text, HFONT font) {
    HWND h = CreateWindowExW(0, L"BUTTON", text,
                             WS_CHILD | WS_TABSTOP | WS_VISIBLE | WS_CLIPSIBLINGS | BS_PUSHBUTTON | BS_OWNERDRAW,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    if (h && font) SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    disable_visual_style(h);
    return h;
}

/* Explorer theme: edit scrollbars/client edges follow the preferred app
 * mode (dark when ForceDark was set), unlike the default theme. */
static void theme_set_explorer(HWND h) {
    if (!h) return;
    HMODULE ux = LoadLibraryW(L"uxtheme.dll");
    if (!ux) return;
    typedef HRESULT (WINAPI *SetWindowThemeFn)(HWND, LPCWSTR, LPCWSTR);
    SetWindowThemeFn fn = (SetWindowThemeFn)GetProcAddress(ux, "SetWindowTheme");
    if (fn) fn(h, L"Explorer", NULL);
    FreeLibrary(ux);
}

/* Dark-mode non-client paint for edits: repaint the client-edge border and
 * built-in scrollbars in theme colors. Hit testing/mouse handling stay with
 * the default edit proc, so scrolling behavior is unchanged. */
/* Fully custom scrollbars: native edit scrollbars are hidden (styles
 * stripped in make_edit) because the system paints them light during
 * drags/paints. Space is reserved via WM_NCCALCSIZE; geometry and scroll
 * position come from EM_* queries, not GetScrollInfo (unavailable without
 * native scrollbar styles). */
static bool edit_wants_vscroll(HWND h) {
    int id = GetDlgCtrlID(h);
    return id == 1002 || id == 1006 || id == 1010;
}

static bool edit_wants_hscroll(HWND h) { return GetDlgCtrlID(h) == 1010; }

static int edit_hpos; /* tracked horizontal scroll pos (logs edit only) */

typedef struct {
    RECT bar;
    RECT track;
    RECT thumb;
    int btn;
} BarGeom;

static void edit_client_win_rect(HWND hwnd, const RECT *wr, RECT *cr) {
    GetClientRect(hwnd, cr);
    POINT co = {cr->left, cr->top};
    ClientToScreen(hwnd, &co);
    int ox = co.x - wr->left, oy = co.y - wr->top;
    cr->left += ox; cr->top += oy; cr->right += ox; cr->bottom += oy;
}

static void edit_font_metrics(HWND hwnd, int *line_h, int *char_w) {
    *line_h = 16;
    *char_w = 8;
    HFONT f = (HFONT)SendMessageW(hwnd, WM_GETFONT, 0, 0);
    HDC dc = GetDC(hwnd);
    if (!dc) return;
    HGDIOBJ old = f ? SelectObject(dc, f) : NULL;
    TEXTMETRICW tm;
    if (GetTextMetricsW(dc, &tm)) {
        if (tm.tmHeight + tm.tmExternalLeading > 0)
            *line_h = tm.tmHeight + tm.tmExternalLeading;
        if (tm.tmAveCharWidth > 0) *char_w = tm.tmAveCharWidth;
    }
    if (old) SelectObject(dc, old);
    ReleaseDC(hwnd, dc);
}

static int edit_visible_lines(HWND hwnd) {
    RECT cr;
    GetClientRect(hwnd, &cr);
    int lh, cw;
    edit_font_metrics(hwnd, &lh, &cw);
    int v = (cr.bottom - cr.top) / lh;
    return v > 0 ? v : 1;
}

static int edit_visible_chars(HWND hwnd) {
    RECT cr;
    GetClientRect(hwnd, &cr);
    int lh, cw;
    edit_font_metrics(hwnd, &lh, &cw);
    int v = (cr.right - cr.left) / cw;
    return v > 0 ? v : 1;
}

static int edit_max_line_len(HWND hwnd) {
    int count = (int)SendMessageW(hwnd, EM_GETLINECOUNT, 0, 0);
    if (count > 5000) count = 5000;
    int mx = 0;
    for (int i = 0; i < count; i++) {
        int len = (int)SendMessageW(hwnd, EM_LINELENGTH, (WPARAM)i, 0);
        if (len > mx) mx = len;
    }
    return mx;
}

static void edit_bar_geom(HWND hwnd, int bar_id, const RECT *cr, int W, int H, BarGeom *out) {
    bool vert = bar_id == OBJID_VSCROLL;
    out->btn = vert ? GetSystemMetrics(SM_CXVSCROLL) : GetSystemMetrics(SM_CYHSCROLL);
    if (vert) SetRect(&out->bar, cr->right, cr->top, W, cr->bottom);
    else SetRect(&out->bar, cr->left, cr->bottom, cr->right, H);
    out->track = out->bar;
    if (vert) { out->track.top += out->btn; out->track.bottom -= out->btn; }
    else { out->track.left += out->btn; out->track.right -= out->btn; }
    int inner_len = vert ? out->track.bottom - out->track.top
                         : out->track.right - out->track.left;
    int start = vert ? out->track.top : out->track.left;
    int tlen = inner_len > 0 ? inner_len : 0;
    int range, page, pos;
    if (vert) {
        range = (int)SendMessageW(hwnd, EM_GETLINECOUNT, 0, 0);
        page = edit_visible_lines(hwnd);
        pos = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
    } else {
        range = edit_max_line_len(hwnd);
        page = edit_visible_chars(hwnd);
        pos = edit_hpos;
    }
    if (range > 0 && inner_len > 0) {
        tlen = (int)((long long)inner_len * page / range);
        if (tlen < 16) tlen = 16;
        if (tlen > inner_len) tlen = inner_len;
        int movable = range - page;
        if (movable > 0) {
            int p = pos;
            if (p < 0) p = 0;
            if (p > movable) p = movable;
            start += (int)((long long)p * (inner_len - tlen) / movable);
        }
    }
    if (vert) SetRect(&out->thumb, out->bar.left, start, out->bar.right, start + tlen);
    else SetRect(&out->thumb, start, out->bar.top, start + tlen, out->bar.bottom);
}

static void paint_dark_scrollbar(Gui *g, HDC hdc, HWND hwnd, int bar_id, const RECT *cr, int W, int H) {
    if (bar_id == OBJID_VSCROLL && !edit_wants_vscroll(hwnd)) return;
    if (bar_id == OBJID_HSCROLL && !edit_wants_hscroll(hwnd)) return;
    BarGeom gm;
    edit_bar_geom(hwnd, bar_id, cr, W, H, &gm);
    RECT bar = gm.bar;
    RECT thumb = gm.thumb;
    HBRUSH trackbr = g->dark ? g->surface_dark : GetSysColorBrush(COLOR_BTNFACE);
    HBRUSH thumbbr = g->dark ? g->btn_dark : GetSysColorBrush(COLOR_BTNFACE);
    FillRect(hdc, &bar, trackbr);
    FillRect(hdc, &thumb, thumbbr);
    HBRUSH border = CreateSolidBrush(g->dark ? RGB(0x4A, 0x52, 0x61) : RGB(0xAD, 0xAD, 0xAD));
    FrameRect(hdc, &thumb, border);
    HBRUSH arrowbr = thumbbr;
    COLORREF arrowc = g->dark ? RGB(0xC8, 0xCD, 0xD6) : RGB(0, 0, 0);
    int b = gm.btn;
    if (b > 0) {
        RECT a1, a2;
        POINT pts1[3], pts2[3];
        if (bar_id == OBJID_VSCROLL) {
            SetRect(&a1, bar.left, bar.top, bar.right, bar.top + b);
            SetRect(&a2, bar.left, bar.bottom - b, bar.right, bar.bottom);
            int cx = (a1.left + a1.right) / 2;
            pts1[0].x = cx - 4; pts1[0].y = a1.top + b / 2 + 2;
            pts1[1].x = cx + 4; pts1[1].y = a1.top + b / 2 + 2;
            pts1[2].x = cx;     pts1[2].y = a1.top + b / 2 - 3;
            pts2[0].x = cx - 4; pts2[0].y = a2.top + b / 2 - 2;
            pts2[1].x = cx + 4; pts2[1].y = a2.top + b / 2 - 2;
            pts2[2].x = cx;     pts2[2].y = a2.top + b / 2 + 3;
        } else {
            SetRect(&a1, bar.left, bar.top, bar.left + b, bar.bottom);
            SetRect(&a2, bar.right - b, bar.top, bar.right, bar.bottom);
            int cy = (a1.top + a1.bottom) / 2;
            pts1[0].x = a1.left + b / 2 + 2; pts1[0].y = cy - 4;
            pts1[1].x = a1.left + b / 2 + 2; pts1[1].y = cy + 4;
            pts1[2].x = a1.left + b / 2 - 3; pts1[2].y = cy;
            pts2[0].x = a2.left + b / 2 - 2; pts2[0].y = cy - 4;
            pts2[1].x = a2.left + b / 2 - 2; pts2[1].y = cy + 4;
            pts2[2].x = a2.left + b / 2 + 3; pts2[2].y = cy;
        }
        FillRect(hdc, &a1, arrowbr);
        FillRect(hdc, &a2, arrowbr);
        FrameRect(hdc, &a1, border);
        FrameRect(hdc, &a2, border);
        HBRUSH abr = CreateSolidBrush(arrowc);
        HGDIOBJ oldb = SelectObject(hdc, abr);
        Polygon(hdc, pts1, 3);
        Polygon(hdc, pts2, 3);
        SelectObject(hdc, oldb);
        DeleteObject(abr);
    }
    DeleteObject(border);
}

static WNDPROC old_edit_proc;

static void paint_dark_edit_nc(Gui *g, HWND hwnd) {
    RECT wr;
    if (!GetWindowRect(hwnd, &wr)) return;
    RECT cr;
    GetClientRect(hwnd, &cr);
    POINT co = {cr.left, cr.top};
    ClientToScreen(hwnd, &co);
    int ox = co.x - wr.left, oy = co.y - wr.top;
    cr.left += ox; cr.top += oy; cr.right += ox; cr.bottom += oy;
    int W = wr.right - wr.left, H = wr.bottom - wr.top;
    HDC hdc = GetWindowDC(hwnd);
    if (!hdc) return;
    HBRUSH bg = theme_bg_brush(g);
    RECT band;
    SetRect(&band, 0, 0, W, cr.top); FillRect(hdc, &band, bg);
    SetRect(&band, 0, cr.bottom, W, H); FillRect(hdc, &band, bg);
    SetRect(&band, 0, cr.top, cr.left, cr.bottom); FillRect(hdc, &band, bg);
    SetRect(&band, cr.right, cr.top, W, cr.bottom); FillRect(hdc, &band, bg);
    HBRUSH border = CreateSolidBrush(g->dark ? RGB(0x4A, 0x52, 0x61) : RGB(0xAD, 0xAD, 0xAD));
    RECT full = {0, 0, W, H};
    FrameRect(hdc, &full, border);
    DeleteObject(border);
    paint_dark_scrollbar(g, hdc, hwnd, OBJID_VSCROLL, &cr, W, H);
    paint_dark_scrollbar(g, hdc, hwnd, OBJID_HSCROLL, &cr, W, H);
    ReleaseDC(hwnd, hdc);
}

#define EDIT_DRAG_TIMER 777

/* Dark scrollbar dragging: take over scrollbar mouse handling so the edit's
 * own tracking loop (which redraws the light thumb) never runs. Scrolling is
 * applied by sending SB_* commands to the original edit proc. */
typedef struct {
    HWND hwnd;
    int sb;      /* SB_VERT / SB_HORZ */
    int mode;    /* 0 thumb, 1 page, 2 arrow */
    int dir;     /* -1 / +1 */
    RECT bar;    /* window coords, whole scrollbar */
    RECT track;  /* window coords, between arrow buttons */
    RECT thumb;
    int grab;
    int ticks;
} ScrollDrag;

static ScrollDrag scroll_drag;

static void drag_send_scroll(HWND hwnd, int sb, int cmd, int pos) {
    /* No native scrollbar styles: apply scrolling via EM_LINESCROLL. */
    int dx = 0, dy = 0;
    if (cmd == SB_THUMBTRACK) {
        if (sb == SB_VERT) {
            int first = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
            dy = pos - first;
        } else {
            dx = pos - edit_hpos;
            edit_hpos = pos;
            if (edit_hpos < 0) edit_hpos = 0;
        }
    } else if (sb == SB_VERT) {
        int page = edit_visible_lines(hwnd);
        switch (cmd) {
        case SB_LINEUP: dy = -1; break;
        case SB_LINEDOWN: dy = 1; break;
        case SB_PAGEUP: dy = -page; break;
        case SB_PAGEDOWN: dy = page; break;
        default: return;
        }
    } else {
        int page = edit_visible_chars(hwnd);
        switch (cmd) {
        case SB_LINELEFT: dx = -1; break;
        case SB_LINERIGHT: dx = 1; break;
        case SB_PAGELEFT: dx = -page; break;
        case SB_PAGERIGHT: dx = page; break;
        default: return;
        }
        edit_hpos += dx;
        if (edit_hpos < 0) edit_hpos = 0;
    }
    CallWindowProcW(old_edit_proc, hwnd, EM_LINESCROLL, (WPARAM)dx, (LPARAM)dy);
}

static int drag_page_cmd(void) {
    if (scroll_drag.sb == SB_VERT) return scroll_drag.dir < 0 ? SB_PAGEUP : SB_PAGEDOWN;
    return scroll_drag.dir < 0 ? SB_PAGELEFT : SB_PAGERIGHT;
}

static int drag_line_cmd(void) {
    if (scroll_drag.sb == SB_VERT) return scroll_drag.dir < 0 ? SB_LINEUP : SB_LINEDOWN;
    return scroll_drag.dir < 0 ? SB_LINELEFT : SB_LINERIGHT;
}

static bool scrollbar_drag_begin(Gui *g, HWND hwnd, LPARAM lp) {
    /* NC mouse messages carry screen coordinates; work in window coords. */
    RECT wr;
    if (!GetWindowRect(hwnd, &wr)) return false;
    POINT pt = {GET_X_LPARAM(lp) - wr.left, GET_Y_LPARAM(lp) - wr.top};
    RECT cr;
    edit_client_win_rect(hwnd, &wr, &cr);
    int W = wr.right - wr.left, H = wr.bottom - wr.top;
    bool hitV = edit_wants_vscroll(hwnd) && pt.x >= cr.right && pt.x < W &&
                pt.y >= cr.top && pt.y < cr.bottom;
    bool hitH = edit_wants_hscroll(hwnd) && pt.y >= cr.bottom && pt.y < H &&
                pt.x >= cr.left && pt.x < cr.right;
    bool corner = edit_wants_vscroll(hwnd) && edit_wants_hscroll(hwnd) &&
                  pt.x >= cr.right && pt.y >= cr.bottom;
    if (!hitV && !hitH && !corner) return false;
    int bar_id = (hitV || corner) ? OBJID_VSCROLL : OBJID_HSCROLL;
    int sb = bar_id == OBJID_VSCROLL ? SB_VERT : SB_HORZ;
    BarGeom gm;
    edit_bar_geom(hwnd, bar_id, &cr, W, H, &gm);
    RECT a1, a2;
    if (sb == SB_VERT) {
        SetRect(&a1, gm.bar.left, gm.bar.top, gm.bar.right, gm.bar.top + gm.btn);
        SetRect(&a2, gm.bar.left, gm.bar.bottom - gm.btn, gm.bar.right, gm.bar.bottom);
    } else {
        SetRect(&a1, gm.bar.left, gm.bar.top, gm.bar.left + gm.btn, gm.bar.bottom);
        SetRect(&a2, gm.bar.right - gm.btn, gm.bar.top, gm.bar.right, gm.bar.bottom);
    }
    memset(&scroll_drag, 0, sizeof(scroll_drag));
    scroll_drag.hwnd = hwnd;
    scroll_drag.sb = sb;
    scroll_drag.bar = gm.bar;
    scroll_drag.track = gm.track;
    scroll_drag.thumb = gm.thumb;
    int mp = sb == SB_VERT ? pt.y : pt.x;
    if (PtInRect(&a1, pt)) { scroll_drag.mode = 2; scroll_drag.dir = -1; }
    else if (PtInRect(&a2, pt)) { scroll_drag.mode = 2; scroll_drag.dir = 1; }
    else if (PtInRect(&gm.thumb, pt)) {
        scroll_drag.mode = 0;
        scroll_drag.grab = mp - (sb == SB_VERT ? gm.thumb.top : gm.thumb.left);
    } else {
        scroll_drag.mode = 1;
        scroll_drag.dir = mp < (sb == SB_VERT ? gm.thumb.top : gm.thumb.left) ? -1 : 1;
    }
    SetCapture(hwnd);
    SetTimer(hwnd, EDIT_DRAG_TIMER, 15, NULL);
    if (scroll_drag.mode == 1) drag_send_scroll(hwnd, sb, drag_page_cmd(), 0);
    else if (scroll_drag.mode == 2) drag_send_scroll(hwnd, sb, drag_line_cmd(), 0);
    paint_dark_edit_nc(g, hwnd);
    return true;
}

static void scrollbar_drag_move(Gui *g, HWND hwnd, POINT sp) {
    if (scroll_drag.mode == 0) {
        RECT wr;
        GetWindowRect(hwnd, &wr);
        POINT pt = {sp.x - wr.left, sp.y - wr.top};
        bool vert = scroll_drag.sb == SB_VERT;
        int range, page;
        if (vert) {
            range = (int)SendMessageW(hwnd, EM_GETLINECOUNT, 0, 0);
            page = edit_visible_lines(hwnd);
        } else {
            range = edit_max_line_len(hwnd);
            page = edit_visible_chars(hwnd);
        }
        int native_movable = range - page;
        int track_len = vert ? scroll_drag.track.bottom - scroll_drag.track.top
                             : scroll_drag.track.right - scroll_drag.track.left;
        int thumb_len = vert ? scroll_drag.thumb.bottom - scroll_drag.thumb.top
                             : scroll_drag.thumb.right - scroll_drag.thumb.left;
        int movable = track_len - thumb_len;
        if (native_movable > 0 && movable > 0) {
            int mp = vert ? pt.y : pt.x;
            int t0 = vert ? scroll_drag.track.top : scroll_drag.track.left;
            int new_pos = (mp - t0 - scroll_drag.grab) * native_movable / movable;
            if (new_pos < 0) new_pos = 0;
            if (new_pos > native_movable) new_pos = native_movable;
            drag_send_scroll(hwnd, scroll_drag.sb, SB_THUMBTRACK, new_pos);
        }
    }
    paint_dark_edit_nc(g, hwnd);
}

static void scrollbar_drag_timer(Gui *g, HWND hwnd) {
    scroll_drag.ticks++;
    if (scroll_drag.mode == 2 && scroll_drag.ticks > 25 && scroll_drag.ticks % 3 == 0)
        drag_send_scroll(hwnd, scroll_drag.sb, drag_line_cmd(), 0);
    else if (scroll_drag.mode == 1 && scroll_drag.ticks > 25 && scroll_drag.ticks % 12 == 0)
        drag_send_scroll(hwnd, scroll_drag.sb, drag_page_cmd(), 0);
    paint_dark_edit_nc(g, hwnd);
}

static void scrollbar_drag_end(Gui *g, HWND hwnd) {
    KillTimer(hwnd, EDIT_DRAG_TIMER);
    memset(&scroll_drag, 0, sizeof(scroll_drag));
    paint_dark_edit_nc(g, hwnd);
}

/* Without WS_VSCROLL the edit does not scroll to follow the caret, so new
 * lines below the fold look like they cannot be entered. Scroll it back. */
static void edit_ensure_caret_visible(HWND hwnd) {
    LONG end_pos = 0;
    LRESULT start = CallWindowProcW(old_edit_proc, hwnd, EM_GETSEL, (WPARAM)&end_pos, 0);
    int line = (int)CallWindowProcW(old_edit_proc, hwnd, EM_LINEFROMCHAR, (WPARAM)start, 0);
    int first = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
    int vis = edit_visible_lines(hwnd);
    int dy = 0;
    if (line < first) dy = line - first;
    else if (line >= first + vis) dy = line - (first + vis - 1);
    if (dy) CallWindowProcW(old_edit_proc, hwnd, EM_LINESCROLL, 0, (LPARAM)dy);
}

/* Without WS_VSCROLL the edit refuses a newline when the caret is on the
 * last visible line. Scroll down first so there is room to insert. */
static void edit_scroll_down_for_newline(HWND hwnd) {
    LONG end_pos = 0;
    LRESULT start = CallWindowProcW(old_edit_proc, hwnd, EM_GETSEL, (WPARAM)&end_pos, 0);
    int line = (int)CallWindowProcW(old_edit_proc, hwnd, EM_LINEFROMCHAR, (WPARAM)start, 0);
    int first = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
    int vis = edit_visible_lines(hwnd);
    if (line >= first + vis - 1)
        CallWindowProcW(old_edit_proc, hwnd, EM_LINESCROLL, 0,
                        (LPARAM)(line - (first + vis - 1) + 1));
}

static bool edit_caret_at_last_visible(HWND hwnd) {
    LONG end_pos = 0;
    LRESULT start = CallWindowProcW(old_edit_proc, hwnd, EM_GETSEL, (WPARAM)&end_pos, 0);
    int line = (int)CallWindowProcW(old_edit_proc, hwnd, EM_LINEFROMCHAR, (WPARAM)start, 0);
    int first = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
    return line >= first + edit_visible_lines(hwnd) - 1;
}

static bool edit_try_scroll_down(HWND hwnd) {
    int before = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
    CallWindowProcW(old_edit_proc, hwnd, EM_LINESCROLL, 0, (LPARAM)1);
    int after = (int)SendMessageW(hwnd, EM_GETFIRSTVISIBLELINE, 0, 0);
    return after > before;
}

/* Insert text at the caret (replacing the selection) by rebuilding the
 * buffer; used when the edit refuses insertion at the last visible line. */
static void edit_insert_at_caret(HWND hwnd, const WCHAR *ins) {
    LONG end_pos = 0;
    LRESULT start = CallWindowProcW(old_edit_proc, hwnd, EM_GETSEL, (WPARAM)&end_pos, 0);
    int len = (int)CallWindowProcW(old_edit_proc, hwnd, WM_GETTEXTLENGTH, 0, 0);
    int ins_len = (int)wcslen(ins);
    WCHAR *buf = xmalloc(((size_t)len + 2) * sizeof(WCHAR));
    CallWindowProcW(old_edit_proc, hwnd, WM_GETTEXT, (WPARAM)(len + 1), (LPARAM)buf);
    WCHAR *nb = xmalloc(((size_t)len + (size_t)ins_len + 1) * sizeof(WCHAR));
    size_t si = (size_t)start, ei = (size_t)end_pos;
    if (si > (size_t)len) si = (size_t)len;
    if (ei < si) ei = si;
    if (ei > (size_t)len) ei = (size_t)len;
    memcpy(nb, buf, si * sizeof(WCHAR));
    memcpy(nb + si, ins, (size_t)ins_len * sizeof(WCHAR));
    memcpy(nb + si + ins_len, buf + ei, ((size_t)len - ei) * sizeof(WCHAR));
    nb[len + ins_len - (ei - si)] = 0;
    CallWindowProcW(old_edit_proc, hwnd, WM_SETTEXT, 0, (LPARAM)nb);
    CallWindowProcW(old_edit_proc, hwnd, EM_SETSEL, (WPARAM)(si + ins_len), (LPARAM)(si + ins_len));
    free(buf);
    free(nb);
    edit_ensure_caret_visible(hwnd);
}

static LRESULT CALLBACK edit_subclass_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    if (!old_edit_proc) return DefWindowProcW(hwnd, msg, wp, lp);
    HWND root = GetAncestor(hwnd, GA_ROOT);
    Gui *g = root ? (Gui *)GetWindowLongPtrW(root, GWLP_USERDATA) : NULL;
    if (msg == WM_SETTEXT) edit_hpos = 0;
    if (msg == WM_NCCALCSIZE && wp) {
        /* Reserve NC space for the custom scrollbars. */
        LRESULT r = CallWindowProcW(old_edit_proc, hwnd, msg, wp, lp);
        NCCALCSIZE_PARAMS *p = (NCCALCSIZE_PARAMS *)lp;
        if (edit_wants_vscroll(hwnd)) p->rgrc[0].right -= GetSystemMetrics(SM_CXVSCROLL);
        if (edit_wants_hscroll(hwnd)) p->rgrc[0].bottom -= GetSystemMetrics(SM_CYHSCROLL);
        return r;
    }
    if (msg == WM_NCHITTEST) {
        RECT wr;
        if (GetWindowRect(hwnd, &wr)) {
            POINT pt = {GET_X_LPARAM(lp) - wr.left, GET_Y_LPARAM(lp) - wr.top};
            RECT cr;
            edit_client_win_rect(hwnd, &wr, &cr);
            int W = wr.right - wr.left, H = wr.bottom - wr.top;
            if (edit_wants_vscroll(hwnd) && pt.x >= cr.right && pt.x < W &&
                pt.y >= cr.top && pt.y < cr.bottom)
                return HTVSCROLL;
            if (edit_wants_hscroll(hwnd) && pt.y >= cr.bottom && pt.y < H &&
                pt.x >= cr.left && pt.x < cr.right)
                return HTHSCROLL;
            if (edit_wants_vscroll(hwnd) && edit_wants_hscroll(hwnd) &&
                pt.x >= cr.right && pt.y >= cr.bottom)
                return HTBOTTOMRIGHT;
        }
        return CallWindowProcW(old_edit_proc, hwnd, msg, wp, lp);
    }
    if (msg == WM_MOUSEWHEEL || msg == WM_MOUSEHWHEEL) {
        /* Without native scrollbar styles the edit ignores the wheel;
         * apply scrolling ourselves via EM_LINESCROLL. */
        int delta = (short)HIWORD(wp);
        UINT lines = 3;
        SystemParametersInfoW(SPI_GETWHEELSCROLLLINES, 0, &lines, 0);
        bool horiz = msg == WM_MOUSEHWHEEL;
        int amount = lines == WHEEL_PAGESCROLL
            ? (horiz ? edit_visible_chars(hwnd) : edit_visible_lines(hwnd))
            : (int)lines;
        int scroll = -(delta * amount) / WHEEL_DELTA;
        if (scroll == 0 && delta != 0) scroll = delta > 0 ? -1 : 1;
        if (horiz) {
            edit_hpos += scroll;
            if (edit_hpos < 0) edit_hpos = 0;
            CallWindowProcW(old_edit_proc, hwnd, EM_LINESCROLL, (WPARAM)scroll, 0);
        } else {
            CallWindowProcW(old_edit_proc, hwnd, EM_LINESCROLL, 0, (LPARAM)scroll);
        }
        if (g) paint_dark_edit_nc(g, hwnd);
        return 0;
    }
    if (g) {
        if (msg == WM_NCLBUTTONDOWN && scrollbar_drag_begin(g, hwnd, lp)) return 0;
        if (scroll_drag.hwnd == hwnd) {
            if (msg == WM_NCMOUSEMOVE) {
                POINT sp = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
                scrollbar_drag_move(g, hwnd, sp);
                return 0;
            }
            if (msg == WM_MOUSEMOVE) {
                POINT sp = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
                ClientToScreen(hwnd, &sp);
                scrollbar_drag_move(g, hwnd, sp);
                return 0;
            }
            if (msg == WM_TIMER && wp == EDIT_DRAG_TIMER) { scrollbar_drag_timer(g, hwnd); return 0; }
            if (msg == WM_NCLBUTTONUP || msg == WM_LBUTTONUP) {
                if (GetCapture() == hwnd) ReleaseCapture();
                scrollbar_drag_end(g, hwnd);
                return 0;
            }
            if (msg == WM_CAPTURECHANGED) {
                KillTimer(hwnd, EDIT_DRAG_TIMER);
                memset(&scroll_drag, 0, sizeof(scroll_drag));
                return 0;
            }
        }

        if (msg == WM_NCPAINT) {
            /* Custom NC paint only (scrollbars have no native styles to draw). */
            paint_dark_edit_nc(g, hwnd);
            if (wp == 1 && lp) DeleteObject((HGDIOBJ)lp);
            return 0;
        }
    }
    if (msg == WM_CHAR && wp == '\r') {
        DWORD st = (DWORD)GetWindowLongW(hwnd, GWL_STYLE);
        if ((st & ES_MULTILINE) && (st & ES_WANTRETURN)) {
            /* The edit refuses a newline that would move the caret past the
             * last visible line when it has no scrollbar. Insert it ourselves
             * by rebuilding the text, then restore the caret and scroll. */
            LONG end_pos = 0;
            LRESULT start = CallWindowProcW(old_edit_proc, hwnd, EM_GETSEL, (WPARAM)&end_pos, 0);
            int len = (int)CallWindowProcW(old_edit_proc, hwnd, WM_GETTEXTLENGTH, 0, 0);
            WCHAR *buf = xmalloc(((size_t)len + 4) * sizeof(WCHAR));
            CallWindowProcW(old_edit_proc, hwnd, WM_GETTEXT, (WPARAM)(len + 1), (LPARAM)buf);
            WCHAR *nb = xmalloc(((size_t)len + 4) * sizeof(WCHAR));
            size_t si = (size_t)start, ei = (size_t)end_pos;
            if (si > (size_t)len) si = (size_t)len;
            if (ei < si) ei = si;
            if (ei > (size_t)len) ei = (size_t)len;
            memcpy(nb, buf, si * sizeof(WCHAR));
            nb[si] = L'\r';
            nb[si + 1] = L'\n';
            memcpy(nb + si + 2, buf + ei, ((size_t)len - ei) * sizeof(WCHAR));
            nb[len + 2 - (ei - si)] = 0;
            CallWindowProcW(old_edit_proc, hwnd, WM_SETTEXT, 0, (LPARAM)nb);
            CallWindowProcW(old_edit_proc, hwnd, EM_SETSEL, (WPARAM)(si + 2), (LPARAM)(si + 2));
            free(buf);
            free(nb);
            edit_ensure_caret_visible(hwnd);
            return 0;
        }
        edit_scroll_down_for_newline(hwnd);
    } else if (msg == WM_CHAR) {
        DWORD st = (DWORD)GetWindowLongW(hwnd, GWL_STYLE);
        if ((st & ES_MULTILINE) && edit_caret_at_last_visible(hwnd) &&
            !edit_try_scroll_down(hwnd)) {
            WCHAR ins[2] = {(WCHAR)wp, 0};
            edit_insert_at_caret(hwnd, ins);
            return 0;
        }
    }
    else if (msg == EM_REPLACESEL) {
        const WCHAR *s = (const WCHAR *)lp;
        if (s && wcschr(s, L'\n')) {
            edit_scroll_down_for_newline(hwnd);
            if (edit_caret_at_last_visible(hwnd)) {
                edit_insert_at_caret(hwnd, s);
                return 0;
            }
        }
    }
    {
        LRESULT r = CallWindowProcW(old_edit_proc, hwnd, msg, wp, lp);
        if (msg == WM_CHAR || msg == WM_KEYDOWN) edit_ensure_caret_visible(hwnd);
        return r;
    }
}

static HWND make_edit(HWND parent, int id, HFONT font, DWORD style, DWORD ex) {
    style &= ~(WS_VSCROLL | WS_HSCROLL); /* custom scrollbars (see above) */
    HWND h = CreateWindowExW(ex, L"EDIT", L"",
                             WS_CHILD | WS_TABSTOP | WS_VISIBLE | WS_CLIPSIBLINGS | style,
                             0, 0, 0, 0, parent, (HMENU)(INT_PTR)id, g_hInstance, NULL);
    if (h && font) SendMessageW(h, WM_SETFONT, (WPARAM)font, TRUE);
    if (h) SendMessageW(h, EM_SETLIMITTEXT, 1000000, 0);
    theme_set_explorer(h);
    if (h) {
        WNDPROC prev = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)edit_subclass_proc);
        if (prev && prev != (WNDPROC)edit_subclass_proc) old_edit_proc = prev;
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
    out->relay_port = 0;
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
     * closed, driver unloaded) before closing the window and quitting. */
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
static void position_status_tick(Gui *g) {
    if (!g->status_static || !g->status_tick_static || !g->font_status || !g->font_tick)
        return;
    RECT sr;
    if (!GetWindowRect(g->status_static, &sr)) return;
    HDC hdc = GetDC(NULL);
    if (!hdc) return;
    WCHAR buf[256];
    int len = GetWindowTextW(g->status_static, buf, ARRAYSIZE(buf));
    SIZE sz = {0, 0};
    HGDIOBJ old = SelectObject(hdc, g->font_status);
    if (len > 0) GetTextExtentPoint32W(hdc, buf, len, &sz);
    SelectObject(hdc, g->font_tick);
    WCHAR tickbuf[4];
    int tlen = GetWindowTextW(g->status_tick_static, tickbuf, ARRAYSIZE(tickbuf));
    SIZE tsz = {0, 0};
    if (tlen > 0) GetTextExtentPoint32W(hdc, tickbuf, tlen, &tsz);
    TEXTMETRICW tm;
    int tick_h = tsz.cy;
    if (GetTextMetricsW(hdc, &tm)) tick_h = tm.tmHeight;
    SelectObject(hdc, old);
    ReleaseDC(NULL, hdc);
    int tick_w = tsz.cx + 8;
    if (tick_w <= 4 || tick_h <= 0) return;
    POINT pt;
    pt.x = sr.right - sz.cx - 8 - tick_w;
    pt.y = (sr.top + sr.bottom) / 2 - tick_h / 2;
    HWND parent = GetParent(g->status_tick_static);
    if (parent) ScreenToClient(parent, &pt);
    /* HWND_TOP: the wide status rect overlaps the tick; keep the tick above
     * it so WS_CLIPSIBLINGS does not clip the glyph away. */
    SetWindowPos(g->status_tick_static, HWND_TOP, pt.x, pt.y, tick_w, tick_h,
                 SWP_NOACTIVATE);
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
    set_text_utf8(g->status_tick_static, state->status == MGR_ERROR ? "✗" : "✓");
    InvalidateRect(g->status_tick_static, NULL, TRUE);
    position_status_tick(g);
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
    WLMargins m18 = {18, 14, 18, 12};   /* MainWindow VBox margins */
    /* declarative HBox/VBox default to Margins{9,9,9,9} unless zeroed */
    WLMargins m9 = {9, 9, 9, 9};
    WLMargins m12 = {12, 8, 12, 10};
    WLMargins m10 = {10, 6, 10, 10};

    WLItem *root = wl_box(1, m18, 9);
    wl_bind(root, g->root_composite);

    /* header: HBox spacing 10 */
    WLItem *header = wl_box(0, m9, 10);
    wl_bind(header, g->header_composite);
    WLItem *iv = wl_imageview(g->app_icon, dpi);
    iv->min_size = wlsize(wl_int_from_96dpi(42, dpi), wl_int_from_96dpi(42, dpi));
    iv->max_size = wlsize(wl_int_from_96dpi(42, dpi), wl_int_from_96dpi(42, dpi));
    wl_bind(iv, g->icon_static);
    wl_item_add(header, iv);
    /* title composite: VBox spacing 1 */
    WLItem *titlebox = wl_box(1, m9, 1);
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
        WLItem *apps_hint = wl_static(L"每行一个程序：填写 exe 文件名或完整路径，按名称精确匹配。",
                                      g->font_bold, ALIGN_H_NEAR_V_CENTER, dpi);
        wl_bind(apps_hint, g->apps_hint_static);
        wl_item_add(apps_gb->children_box, apps_hint);
        WLItem *row = wl_box(0, m9, 8);
        wl_bind(row, g->apps_row);
        WLItem *apps_edit = wl_textedit(g->apps_edit, g->font_bold, dpi, L"");
        apps_edit->min_size = wlsize(0, wl_int_from_96dpi(70, dpi));
        wl_bind(apps_edit, g->apps_edit);
        wl_item_add(row, apps_edit);
        WLItem *choose = wl_button(L"选择 exe…", g->font_bold, dpi);
        choose->min_size = wlsize(wl_int_from_96dpi(95, dpi), wl_int_from_96dpi(30, dpi));
        wl_button_measure(choose, g->choose_button);
        wl_bind(choose, g->choose_button);
        wl_item_add(row, choose);
        wl_item_add(apps_gb->children_box, row);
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

    /* buttons row: HBox spacing 8. The leading Composite{StretchFactor:1}
     * has no Layout, so Walk gives it no layout item; the buttons share the
     * whole row width. */
    WLItem *buttons = wl_box(0, m9, 8);
    wl_bind(buttons, g->buttons_row);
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
    position_status_tick(g);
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
                SetBkColor(hdc, RGB(0x2A, 0x2F, 0x38));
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
        if (dis->CtlType == ODT_STATIC && dis->CtlID == 1) {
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
                SetBkColor(hdc, RGB(0x2A, 0x2F, 0x38));
                SetTextColor(hdc, RGB(0xE8, 0xEA, 0xEF));
                return (LRESULT)g->surface_dark;
            }
            return (LRESULT)GetStockObject(WHITE_BRUSH);
        }
        return DefWindowProcW(hwnd, msg, wp, lp);
    case WM_COMMAND: {
        if (!g) break;
        int id = LOWORD(wp);
        if (id == IDC_SAVE_BUTTON) do_save(g);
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
    case WM_MOUSEWHEEL:
    case WM_MOUSEHWHEEL: {
        /* DefWindowProc only forwards wheel messages to children with
         * scrollbar styles; ours have none, so forward to the edit under
         * the cursor ourselves. */
        if (g) {
            POINT pt = {GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
            HWND w = WindowFromPoint(pt);
            if (w && GetAncestor(w, GA_ROOT) == hwnd) {
                WCHAR cls[16];
                if (GetClassNameW(w, cls, ARRAYSIZE(cls)) && lstrcmpiW(cls, L"Edit") == 0) {
                    SendMessageW(w, msg, wp, lp);
                    return 0;
                }
            }
        }
        break;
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
    g->status_static = make_static(g->header_composite, IDC_STATUS_STATIC, L"已停止", g->font_status, SS_RIGHT);
    g->status_tick_static = make_static(g->header_composite, IDC_STATUS_TICK_STATIC, L"✓", g->font_tick, SS_CENTER | SS_CENTERIMAGE);
    g->separator = make_container(g->root_composite, IDC_SEPARATOR);

    g->apps_groupbox = make_groupbox(g->root_composite, IDC_APPS_GROUPBOX, L"应用程序", g->font_bold, &g->apps_groupbox_btn);
    g->apps_composite = make_container(g->apps_groupbox, IDC_APPS_COMPOSITE);
    /* Walk's GroupBox font is inherited by all descendants that don't
     * declare their own font, so its labels/edits/buttons are bold. */
    g->apps_hint_static = make_static(g->apps_composite, IDC_APPS_HINT_STATIC,
        L"每行一个程序：填写 exe 文件名或完整路径，按名称精确匹配。", g->font_bold, 0);
    g->apps_row = make_container(g->apps_composite, IDC_APPS_ROW);
    g->apps_edit = make_edit(g->apps_row, IDC_APPS_EDIT, g->font_bold,
                             ES_MULTILINE | ES_WANTRETURN | WS_VSCROLL, WS_EX_CLIENTEDGE);
    g->choose_button = make_button(g->apps_row, IDC_CHOOSE_EXE, L"选择 exe…", g->font_bold);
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
                                ES_MULTILINE | ES_WANTRETURN | WS_VSCROLL, WS_EX_CLIENTEDGE);
    set_edit_from_list(g->domains_edit, &initial->config.domains);

    g->buttons_row = make_container(g->root_composite, IDC_BUTTONS_ROW);
    g->save_button = make_button(g->buttons_row, IDC_SAVE_BUTTON, L"保存配置", g->font_bold);
    g->start_button = make_button(g->buttons_row, IDC_START_BUTTON, L"启动代理", g->font_bold);
    g->theme_button = make_button(g->buttons_row, IDC_THEME_BUTTON, L"深色模式", g->font_bold);

    g->logs_groupbox = make_groupbox(g->root_composite, IDC_LOGS_GROUPBOX, L"运行日志", g->font_bold, &g->logs_groupbox_btn);
    g->logs_composite = make_container(g->logs_groupbox, IDC_LOGS_COMPOSITE);
    g->logs_edit = make_edit(g->logs_composite, IDC_LOGS_EDIT, g->font_bold,
                             ES_MULTILINE | ES_READONLY | ES_WANTRETURN | WS_VSCROLL | WS_HSCROLL,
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
                    g->domains_edit, g->save_button, g->start_button, g->logs_edit};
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
    idx = (idx + (backward ? n - 1 : 1)) % n;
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

int run_desktop(Manager *mgr, char *err, size_t errlen) {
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
    g.surface_dark = CreateSolidBrush(RGB(0x2A, 0x2F, 0x38));
    g.btn_dark = CreateSolidBrush(RGB(0x33, 0x39, 0x45));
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
    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);
    do_layout(&g);
    /* Walk leaves initial focus to the first tab stop, which is the apps
     * edit (the Z-order default would pick the last created button). */
    SetFocus(g.apps_edit);
    SetTimer(hwnd, 1, 400, NULL);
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
