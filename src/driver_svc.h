#ifndef MYAPPNETC_DRIVER_SVC_H
#define MYAPPNETC_DRIVER_SVC_H

#include "util.h"

/* driver_windows.go: WinDivert kernel service unload on stop. */
int unload_windivert_driver(char *err, size_t errlen);
bool windivert_service_present(void);

/* Testable core (fake service in tests), mirroring unloadWinDivertService. */
typedef struct {
    void *ctx;
    /* return 0 ok (*state_out = SERVICE_*), -1 with *gle_out on failure */
    int (*control_stop)(void *ctx, DWORD *state_out, DWORD *gle_out);
    int (*query)(void *ctx, DWORD *state_out, DWORD *gle_out);
    int (*delete_svc)(void *ctx, DWORD *gle_out);
} WinDivertSvcOps;

int unload_windivert_service(const WinDivertSvcOps *ops, int timeout_ms, char *err, size_t errlen);

#endif
