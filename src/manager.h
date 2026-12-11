#ifndef MYAPPNETC_MANAGER_H
#define MYAPPNETC_MANAGER_H

#include "util.h"
#include "config.h"

typedef enum {
    MGR_STOPPED = 0,
    MGR_STARTING,
    MGR_RUNNING,
    MGR_STOPPING,
    MGR_ERROR
} ManagerStatus;

const char *manager_status_string(ManagerStatus s);

typedef struct Manager Manager;

typedef struct {
    ManagerStatus status;
    char *last_error;     /* owned */
    UserConfig config;    /* cleaned copy (owned) */
    char *config_path;    /* owned */
    StrList logs;         /* owned copies */
} ManagerState;

Manager *manager_new(const char *config_path, char *err, size_t errlen);
void manager_free(Manager *m);
int manager_save(Manager *m, const UserConfig *cfg, char *err, size_t errlen);
int manager_start(Manager *m, const UserConfig *cfg, char *err, size_t errlen);
bool manager_stop(Manager *m);
int manager_shutdown(Manager *m, int timeout_ms, char *err, size_t errlen);
void manager_reap_finished(Manager *m); /* call from GUI thread periodically */
void manager_state(Manager *m, ManagerState *out);
void manager_state_free(ManagerState *s);
const char *manager_config_path(Manager *m);

/* Engine-log translation (manager.go translateEngineLog). Args pre-rendered. */
char *translate_engine_log(const char *format, const char *a1, const char *a2,
                           const char *a3, const char *a4, const char *a5);

#endif
