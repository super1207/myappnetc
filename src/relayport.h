#ifndef MYAPPNETC_RELAYPORT_H
#define MYAPPNETC_RELAYPORT_H

#include "util.h"

int find_free_relay_port(uint16_t excluded, uint16_t *out, char *err, size_t errlen);

#endif
