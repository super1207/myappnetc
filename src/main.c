#include "util.h"
#include "manager.h"
#include "gui.h"
#include "single_instance.h"
#include "sockutil.h"

HINSTANCE g_hInstance = NULL;

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    bool tray_start = lpCmdLine && lstrcmpiW(lpCmdLine, L"--tray") == 0;
    (void)nCmdShow;
    g_hInstance = hInstance;
    sock_init_once();
    char err[2048] = {0};
    if (!acquire_single_instance()) {
        DWORD error = GetLastError();
        if (tray_start && error == ERROR_ALREADY_EXISTS) return 0;
        if (error == ERROR_ALREADY_EXISTS) {
            show_notice("MyAppNet", "此路径下的 MyAppNet 已在运行。\n\n如果看不到窗口，请检查系统托盘：右键图标可打开主窗口或退出。");
        } else {
            set_err_win32(err, sizeof(err), "检查程序实例失败：", error);
            show_fatal_error("MyAppNet", err);
        }
        return 0;
    }
    char *config_path = default_config_path(err, sizeof(err));
    if (!config_path) {
        show_fatal_error("MyAppNet", err);
        release_single_instance();
        return 0;
    }
    Manager *manager = manager_new(config_path, err, sizeof(err));
    free(config_path);
    if (!manager) {
        show_fatal_error("MyAppNet", err);
        release_single_instance();
        return 0;
    }
    char rerr[2048];
    rerr[0] = 0;
    if (run_desktop(manager, tray_start, rerr, sizeof(rerr)) != 0) {
        show_fatal_error("MyAppNet", rerr);
    }
    manager_free(manager);
    release_single_instance();
    return 0;
}
