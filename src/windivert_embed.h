#ifndef MYAPPNETC_WINDIVERT_EMBED_H
#define MYAPPNETC_WINDIVERT_EMBED_H

#include "util.h"

/* Resources (myappnet.rc / tests resources): WinDivert.dll ID 201, .sys ID 202. */
#define IDR_WINDIVERT_DLL 201
#define IDR_WINDIVERT_SYS 202

/* Extract embedded WinDivert binaries next to exe (validate bytes, replace if
 * different). out_dir receives malloc'd UTF-8 directory on success. */
int ensure_windivert_runtime(char **out_dir, char *err, size_t errlen);
/* Core with explicit directory + resource getter (tests may use real resources). */
int extract_windivert(const char *directory, char *err, size_t errlen);
bool windivert_resource_data(int id, const uint8_t **data, size_t *len);

#endif
