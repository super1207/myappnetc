#ifndef MYAPPNETC_DIVERT_DRIVER_H
#define MYAPPNETC_DIVERT_DRIVER_H

#include "divert_packet.h"

typedef struct DivertDriver DivertDriver;

/* Loads WinDivert.dll from dll_dir and WinDivertOpen(filter) (network layer).
 * Fails when not elevated, DLL missing, or driver cannot load. */
DivertDriver *divert_driver_open(const char *dll_dir, const char *filter, int16_t priority, char *err, size_t errlen);
int divert_driver_recv(DivertDriver *d, uint8_t *buf, size_t buf_len, uint32_t *recv_len,
                       DivertAddress *addr, char *err, size_t errlen);
int divert_driver_inject(DivertDriver *d, uint8_t *buf, size_t len, DivertAddress *addr,
                         bool modified, char *err, size_t errlen);
int divert_driver_stop_receive(DivertDriver *d, char *err, size_t errlen);
void divert_driver_close(DivertDriver *d, const char *dir);           /* WinDivertClose + FreeLibrary, once */
void divert_driver_close_handle(DivertDriver *d);    /* WinDivertClose only (DLL stays loaded); idempotent */

#endif
