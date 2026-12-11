#ifndef MYAPPNETC_CONFIG_H
#define MYAPPNETC_CONFIG_H

#include "util.h"
#include "divert.h"

typedef struct {
    StrList apps;
    char *socks5;
    StrList domains;
    long long relay_port; /* 0 = auto */
    bool legacy_filters_cleared;
} UserConfig;

void user_config_init(UserConfig *c);
void user_config_free(UserConfig *c);
void user_config_copy(UserConfig *dst, const UserConfig *src);
void user_config_set_socks5(UserConfig *c, const char *s);
UserConfig user_config_default(void);

char *default_config_path(char *err, size_t errlen); /* caller frees */
int load_user_config(const char *path, UserConfig *out, char *err, size_t errlen);
int save_user_config(const char *path, const UserConfig *cfg, char *err, size_t errlen);

void user_config_clean(UserConfig *c); /* in place: trim lists, default socks5 */
int validate_user_config(UserConfig *cfg, char *err, size_t errlen); /* cfg normalized in place on success */

/* engineConfig / handlerEngineConfig (config.go): validate via engine rules.
 * On success out_validate holds cleaned config; out_engine filled (socks5 as in
 * input for engine_config, cleared for handler_engine_config). */
int engine_config(const UserConfig *in, UserConfig *out_clean,
                  DivertConfig *out_engine, char *err, size_t errlen);
int handler_engine_config(const UserConfig *in, UserConfig *out_clean,
                          DivertConfig *out_engine, char *err, size_t errlen);

#endif
