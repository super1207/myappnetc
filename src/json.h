#ifndef MYAPPNETC_JSON_H
#define MYAPPNETC_JSON_H

#include "util.h"

/* Minimal strict JSON DOM parser mirroring encoding/json behavior needed by
 * config loading: object/array/string/number/true/false/null, \u escapes with
 * surrogate pairs, control characters rejected, trailing data detectable. */
typedef enum { J_NULL, J_BOOL, J_NUMBER, J_STRING, J_ARRAY, J_OBJECT } JsonType;

typedef struct JsonVal JsonVal;
typedef struct {
    char *key;      /* decoded UTF-8 */
    JsonVal *value;
} JsonPair;

struct JsonVal {
    JsonType type;
    bool boolean;
    char *string;       /* STRING decoded, or NUMBER raw token */
    JsonVal **items;    /* ARRAY */
    size_t len, cap;
    JsonPair *pairs;    /* OBJECT */
    size_t plen, pcap;
};

JsonVal *json_parse(const char *text, char *err, size_t errlen); /* one value; trailing handled by caller via json_parse_one */
JsonVal *json_parse_one(const char *text, const char **end_out, char *err, size_t errlen);
void json_free(JsonVal *v);
const JsonVal *json_obj_get_exact(const JsonVal *obj, const char *key);
const JsonVal *json_obj_get_fold(const JsonVal *obj, const char *key); /* Go encoding/json field matching: last case-insensitive match wins */
/* Append Go-encoding/json-escaped string (with HTML escaping, as Encoder default). */
void json_escape_into(StrBuf *b, const char *s);

#endif
