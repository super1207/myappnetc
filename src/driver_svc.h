#ifndef MYAPPNETC_DRIVER_SVC_H
#define MYAPPNETC_DRIVER_SVC_H

#include "util.h"

/* driver_windows.go: WinDivert kernel service unload on stop. */
int unload_windivert_driver(char *err, size_t errlen);
bool windivert_service_present(void);

#endif
