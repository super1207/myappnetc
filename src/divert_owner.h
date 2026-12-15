#ifndef MYAPPNETC_DIVERT_OWNER_H
#define MYAPPNETC_DIVERT_OWNER_H

#include "divert.h"
#include "divert_packet.h"

/* Pure owner-table scan (owner_table.go findOwner). */
int divert_find_owner(const uint8_t *table, size_t len, int row_size,
                      const DivertTuple *key, uint32_t *pid_out, char *err, size_t errlen);

/* Route resolver: process path + original remote -> route name or "" (never NULL). */
typedef const char *(*DivertSelectRouteFn)(void *ctx, const char *process_path, const AddrPort *remote);

/* Process matcher with PID->path cache (owner_windows.go processMatcher). */
typedef struct DivertProcessMatcher DivertProcessMatcher;
DivertProcessMatcher *divert_matcher_new(DivertSelectRouteFn select_route, void *select_ctx);
void divert_matcher_free(DivertProcessMatcher *m);
/* Returns an owned app filename on match and route name (caller frees with free(); NULL/"" means no interception)
 * or -1 with err filled. */
int divert_matcher_matches(DivertProcessMatcher *m, const DivertTuple *key,
                           char **route_out, char **app_out, char *err, size_t errlen);

int divert_match_pid(DivertProcessMatcher *m, const DivertTuple *key, uint32_t pid,
                     char **route_out, char **app_out, char *err, size_t errlen);
#endif
