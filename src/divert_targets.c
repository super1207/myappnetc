#include "divert_targets.h"
#include <string.h>
#include <ctype.h>
#include <stdio.h>

void divert_target_set_free(DivertTargetSet *s) {
    for (size_t i = 0; i < s->nrules; i++) {
        free(s->rules[i].ips);
        free(s->rules[i].ports);
    }
    free(s->rules);
    free(s->filter);
    memset(s, 0, sizeof(*s));
}

/* Build last address of a masked prefix. */
static IpAddr prefix_last(const IpPrefix *pfx) {
    IpAddr a = pfx->addr;
    int nbytes = a.family == 4 ? 4 : 16;
    for (int i = 0; i < nbytes; i++) {
        int bitpos = i * 8;
        if (bitpos >= pfx->bits) a.bytes[i] = 0xFF;
        else if (bitpos + 8 > pfx->bits) {
            int keep = pfx->bits - bitpos;
            a.bytes[i] |= (uint8_t)(0xFF >> keep);
        }
    }
    return a;
}

int divert_compile_targets(const DivertTargetRule *rules, size_t nrules,
                           DivertTargetSet *out, char *err, size_t errlen) {
    memset(out, 0, sizeof(*out));
    out->filter = xstrdup("true");
    if (nrules > 32) {
        set_err(err, errlen, "targets supports at most 32 rules");
        return -1;
    }
    StrBuf exprs; sb_init(&exprs);
    size_t selectors = 0;
    bool first_expr = true;
    out->rules = xmalloc(sizeof(DivertCompiledRule) * (nrules ? nrules : 1));
    out->nrules = 0;
    for (size_t i = 0; i < nrules; i++) {
        const DivertTargetRule *rule = &rules[i];
        selectors += rule->ips.len + rule->ports.len;
        if (selectors > 64) {
            set_err(err, errlen, "targets supports at most 64 IP/port selectors");
            sb_free(&exprs);
            divert_target_set_free(out);
            return -1;
        }
        DivertCompiledRule compiled;
        memset(&compiled, 0, sizeof(compiled));
        StrBuf ips, ports;
        sb_init(&ips); sb_init(&ports);
        bool first_ip = true, first_port = true;
        for (size_t k = 0; k < rule->ips.len; k++) {
            const char *value = rule->ips.items[k];
            IpPrefix prefix;
            memset(&prefix, 0, sizeof(prefix));
            bool ok;
            if (strchr(value, '/')) ok = prefix_parse(value, &prefix);
            else {
                IpAddr a;
                ok = ip_parse(value, &a);
                if (ok) {
                    memset(&prefix, 0, sizeof(prefix));
                    prefix.addr = a;
                    prefix.bits = ip_bitlen(&a);
                    prefix.valid = true;
                    ip_prefix_masked(&prefix);
                }
            }
            if (strchr(value, '%') || !ok || !prefix.valid || prefix.addr.zone[0] || ip_is4in6(&prefix.addr)) {
                set_err(err, errlen, "targets[%zu]: invalid IP or CIDR \"%s\" (use native IPv4/IPv6, without zones)", i, value);
                sb_free(&ips); sb_free(&ports); sb_free(&exprs);
                free(compiled.ips); free(compiled.ports);
                divert_target_set_free(out);
                return -1;
            }
            compiled.ips = xrealloc(compiled.ips, sizeof(IpPrefix) * (compiled.nips + 1));
            compiled.ips[compiled.nips++] = prefix;
            IpAddr first = prefix.addr;
            IpAddr last = prefix_last(&prefix);
            const char *family = first.family == 6 ? "ipv6" : "ip";
            const char *field = first.family == 6 ? "ipv6.DstAddr" : "ip.DstAddr";
            char fs[160], ls[160];
            ip_format(&first, fs, sizeof(fs));
            ip_format(&last, ls, sizeof(ls));
            if (!first_ip) sb_puts(&ips, " or ");
            first_ip = false;
            if (ip_equal(&first, &last))
                sb_printf(&ips, "(%s and %s == %s)", family, field, fs);
            else
                sb_printf(&ips, "(%s and %s >= %s and %s <= %s)", family, field, fs, field, ls);
        }
        for (size_t k = 0; k < rule->ports.len; k++) {
            const char *value = rule->ports.items[k];
            /* split on '-' (Go strings.Split): >2 parts invalid */
            int parts = 1;
            for (const char *p = value; *p; p++) if (*p == '-') parts++;
            if (parts > 2) {
                set_err(err, errlen, "targets[%zu]: invalid port range \"%s\"", i, value);
                sb_free(&ips); sb_free(&ports); sb_free(&exprs);
                free(compiled.ips); free(compiled.ports);
                divert_target_set_free(out);
                return -1;
            }
            char buf[64];
            if (strlen(value) >= sizeof(buf)) {
                set_err(err, errlen, "targets[%zu]: invalid port or range \"%s\"", i, value);
                sb_free(&ips); sb_free(&ports); sb_free(&exprs);
                free(compiled.ips); free(compiled.ports);
                divert_target_set_free(out);
                return -1;
            }
            memcpy(buf, value, strlen(value) + 1);
            char *dash = strchr(buf, '-');
            const char *s1 = buf;
            const char *s2 = dash ? dash + 1 : NULL;
            if (dash) *dash = 0;
            uint16_t first = 0, last = 0;
            bool bad = false;
            /* parse: nonempty, digits only, 1..65535 */
            for (int which = 0; which < 2; which++) {
                const char *s = which == 0 ? s1 : s2;
                if (which == 1 && !s2) break;
                if (!*s) { bad = true; break; }
                long v = 0;
                for (const char *p = s; *p; p++) {
                    if (!isdigit((unsigned char)*p)) { bad = true; break; }
                    v = v * 10 + (*p - '0');
                    if (v > 65535) { bad = true; break; }
                }
                if (bad) break;
                if (v == 0) { bad = true; break; }
                if (which == 0) first = (uint16_t)v; else last = (uint16_t)v;
            }
            if (!bad && !s2) last = first;
            if (bad || first > last) {
                set_err(err, errlen, "targets[%zu]: invalid port or range \"%s\"", i, value);
                sb_free(&ips); sb_free(&ports); sb_free(&exprs);
                free(compiled.ips); free(compiled.ports);
                divert_target_set_free(out);
                return -1;
            }
            compiled.ports = xrealloc(compiled.ports, sizeof(DivertPortRange) * (compiled.nports + 1));
            compiled.ports[compiled.nports].first = first;
            compiled.ports[compiled.nports].last = last;
            compiled.nports++;
            if (!first_port) sb_puts(&ports, " or ");
            first_port = false;
            if (first == last) sb_printf(&ports, "tcp.DstPort == %u", first);
            else sb_printf(&ports, "(tcp.DstPort >= %u and tcp.DstPort <= %u)", first, last);
        }
        const char *ip_expr = ips.data ? ips.data : "true";
        const char *port_expr = ports.data ? ports.data : "true";
        if (!first_expr) sb_puts(&exprs, " or ");
        first_expr = false;
        sb_printf(&exprs, "((%s) and (%s))", ip_expr, port_expr);
        sb_free(&ips); sb_free(&ports);
        out->rules[out->nrules++] = compiled;
    }
    if (nrules > 0) {
        free(out->filter);
        out->filter = sb_finish(&exprs);
    } else {
        sb_free(&exprs);
    }
    return 0;
}

bool divert_target_set_matches(const DivertTargetSet *s, const AddrPort *target) {
    if (!s || s->nrules == 0) return true;
    for (size_t i = 0; i < s->nrules; i++) {
        const DivertCompiledRule *r = &s->rules[i];
        bool ip_ok = r->nips == 0, port_ok = r->nports == 0;
        for (size_t k = 0; k < r->nips; k++)
            if (prefix_contains(&r->ips[k], &target->addr)) ip_ok = true;
        for (size_t k = 0; k < r->nports; k++)
            if (target->port >= r->ports[k].first && target->port <= r->ports[k].last) port_ok = true;
        if (ip_ok && port_ok) return true;
    }
    return false;
}

char *divert_packet_filter(const DivertTargetSet *s, uint16_t relay_port) {
    return xasprintf("outbound and tcp and !loopback and ((%s) or tcp.SrcPort == %u)",
                     s && s->filter ? s->filter : "true", relay_port);
}
