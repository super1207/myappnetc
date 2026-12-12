#include "relayport.h"
#include "sockutil.h"
#include <string.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>

int parse_relay_port(const char *text_in, long long *out, char *err, size_t errlen) {
    char *text = trim_space(text_in);
    if (!*text) {
        free(text);
        *out = 0;
        return 0;
    }
    /* strconv.Atoi semantics: optional sign, digits only */
    const char *p = text;
    if (*p == '+' || *p == '-') p++;
    bool ok = *p != 0;
    for (; *p; p++) if (!isdigit((unsigned char)*p)) ok = false;
    long v = ok ? strtol(text, NULL, 10) : 0;
    free(text);
    if (!ok || v < 1 || v > 65535) {
        set_err(err, errlen, "本地中继端口必须是 1-65535 的数字；留空则自动选择");
        return -1;
    }
    *out = v;
    return 0;
}

void relay_port_text(long long port, char *out, size_t outlen) {
    if (port == 0) snprintf(out, outlen, "");
    else snprintf(out, outlen, "%lld", port);
}

static int try_bind_port(int family, uint16_t port, uint16_t *actual_port, char *err, size_t errlen) {
    SOCKET s = socket(family, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) {
        sock_format_error(err, errlen, WSAGetLastError());
        return -1;
    }
    struct sockaddr_storage sa;
    int salen;
    memset(&sa, 0, sizeof(sa));
    if (family == AF_INET) {
        struct sockaddr_in *in = (struct sockaddr_in *)&sa;
        in->sin_family = AF_INET;
        in->sin_addr.s_addr = htonl(0);
        in->sin_port = htons(port);
        salen = sizeof(*in);
    } else {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)&sa;
        in6->sin6_family = AF_INET6;
        in6->sin6_addr = in6addr_any;
        in6->sin6_port = htons(port);
        BOOL only = TRUE;
        setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (const char *)&only, sizeof(only));
        salen = sizeof(*in6);
    }
    if (bind(s, (struct sockaddr *)&sa, salen) == SOCKET_ERROR) {
        sock_format_error(err, errlen, WSAGetLastError());
        closesocket(s);
        return -1;
    }
    if (listen(s, 1) == SOCKET_ERROR) {
        sock_format_error(err, errlen, WSAGetLastError());
        closesocket(s);
        return -1;
    }
    struct sockaddr_storage bound;
    int blen = sizeof(bound);
    if (getsockname(s, (struct sockaddr *)&bound, &blen) == 0) {
        if (bound.ss_family == AF_INET)
            *actual_port = ntohs(((struct sockaddr_in *)&bound)->sin_port);
        else
            *actual_port = ntohs(((struct sockaddr_in6 *)&bound)->sin6_port);
    }
    closesocket(s);
    return 0;
}

int find_free_relay_port(uint16_t excluded, uint16_t *out, char *err, size_t errlen) {
    sock_init_once();
    for (int attempt = 0; attempt < 20; attempt++) {
        uint16_t port = 0;
        char ebuf[512];
        if (try_bind_port(AF_INET, 0, &port, ebuf, sizeof(ebuf)) != 0) {
            set_err(err, errlen, "查找空闲中继端口：%s", ebuf);
            return -1;
        }
        if (!port || port == excluded) continue;
        uint16_t dummy = 0;
        if (try_bind_port(AF_INET6, port, &dummy, ebuf, sizeof(ebuf)) != 0) continue;
        *out = port;
        return 0;
    }
    set_err(err, errlen, "未能找到可用的本地中继端口");
    return -1;
}
