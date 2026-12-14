#ifndef MYAPPNETC_SNIFF_H
#define MYAPPNETC_SNIFF_H

#include "util.h"

/* sniff.go: extract hostname from TLS SNI or HTTP Host/CONNECT. */
/* caller frees; "" when none or when the TLS SNI is a known ECH cover domain. */
char *sniff_host(const uint8_t *data, size_t len);
int needed_bytes(const uint8_t *data, size_t len, int limit);
bool looks_like_http(const uint8_t *data, size_t len);
char *sanitize_host(const char *value);                        /* caller frees */

#endif
