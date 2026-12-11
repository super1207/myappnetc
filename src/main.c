#include "util.h"
#include "manager.h"
#include "gui.h"
#include "single_instance.h"
#include "sockutil.h"

HINSTANCE g_hInstance = NULL;

int APIENTRY wWinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPWSTR lpCmdLine, int nCmdShow) {
    (void)hPrevInstance;
    (void)lpCmdLine;
    (void)nCmdShow;
    g_hInstance = hInstance;
    sock_init_once();
    if (!acquire_single_instance()) {
        show_notice("MyAppNet", "MyAppNet 已在运行。\n\n如果看不到窗口，请检查系统托盘：右键图标可打开主窗口或退出。");
        return 0;
    }
    char err[2048];
    err[0] = 0;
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
    if (run_desktop(manager, rerr, sizeof(rerr)) != 0) {
        show_fatal_error("MyAppNet", rerr);
    }
    manager_free(manager);
    release_single_instance();
    return 0;
}
