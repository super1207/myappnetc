#ifndef MYAPPNETC_DOMAIN_H
#define MYAPPNETC_DOMAIN_H

#include "util.h"
#include "netaddr.h"

/* domainMatcher (domain.go): exact names + "*.suffix" subdomain patterns. */
typedef struct {
    StrList exact;
    StrList suffixes; /* sorted, without "*." */
} DomainMatcher;

int domain_compile(const char *const *domains, size_t n, DomainMatcher *out, char *err, size_t errlen);
int domain_compile_list(const StrList *domains, DomainMatcher *out, char *err, size_t errlen);
void domain_matcher_free(DomainMatcher *m);
bool domain_matcher_empty(const DomainMatcher *m);
bool domain_matches(const DomainMatcher *m, const char *host);
char *normalize_domain(const char *domain, char *err, size_t errlen); /* NULL + err on failure */

#endif
