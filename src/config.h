#ifndef MYAPPNETC_CONFIG_H
#define MYAPPNETC_CONFIG_H

#include "util.h"
#include "divert.h"

/* Product-fixed engine settings. These are intentionally not configurable
 * through config.json. */
#define MYAPPNET_RELAY_PORT 0u                  /* 0 = auto-select a free relay port */
#define MYAPPNET_WINDIVERT_PRIORITY 100

typedef struct {
    StrList apps;
    char *socks5;
    StrList domains;
    bool auto_start_proxy;
    bool dark_theme;
    bool legacy_filters_cleared; /* internal migration flag, never persisted */
    bool fixed_options_ignored;  /* internal migration flag, never persisted */
} UserConfig;

void user_config_init(UserConfig *c);
void user_config_free(UserConfig *c);
void user_config_copy(UserConfig *dst, const UserConfig *src);
void user_config_set_socks5(UserConfig *c, const char *s);

char *default_config_path(char *err, size_t errlen); /* caller frees */
int load_user_config(const char *path, UserConfig *out, char *err, size_t errlen);
int save_user_config(const char *path, const UserConfig *cfg, char *err, size_t errlen);

void user_config_clean(UserConfig *c); /* in place: trim lists, default socks5 */
int validate_user_config(UserConfig *cfg, char *err, size_t errlen); /* cfg normalized in place on success */

#endif
