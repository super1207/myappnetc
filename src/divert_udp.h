#pragma once
#include "divert_driver.h"
#include "divert_owner.h"

typedef struct UdpRouter UdpRouter;
UdpRouter *udp_start(DivertProxy *proxy, DivertDriver *driver, DivertProcessMatcher *matcher,
                     HANDLE cancel, volatile LONG64 *traffic);
bool udp_submit(UdpRouter *u, uint8_t *raw, size_t len, DivertAddress *addr);
void udp_free(UdpRouter *u);
