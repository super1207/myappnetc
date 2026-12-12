#ifndef MYAPPNETC_RELAYPORT_H
#define MYAPPNETC_RELAYPORT_H

#include "util.h"

int parse_relay_port(const char *text, long long *out, char *err, size_t errlen); /* 0 ok */
void relay_port_text(long long port, char *out, size_t outlen);
int find_free_relay_port(uint16_t excluded, uint16_t *out, char *err, size_t errlen);

#endif
