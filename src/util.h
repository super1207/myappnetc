#ifndef MYAPPNETC_UTIL_H
#define MYAPPNETC_UTIL_H

#define WIN32_LEAN_AND_MEAN
#include <winsock2.h> /* must precede windows.h or Winsock1 headers block v2 definitions */
#include <windows.h>
#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdlib.h>

/* UTF-8 strings are used for every internal text value (mirroring Go strings).
 * Wide conversion happens only at Win32 boundaries. */

void *xmalloc(size_t n);
void *xcalloc(size_t count, size_t size);
void *xrealloc(void *p, size_t n);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);
char *xasprintf(const char *fmt, ...);

/* Dynamic byte buffer (always NUL-terminated when used as string). */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} StrBuf;

void sb_init(StrBuf *b);
void sb_free(StrBuf *b);
void sb_putn(StrBuf *b, const void *p, size_t n);
void sb_puts(StrBuf *b, const char *s);
void sb_putc(StrBuf *b, char c);
void sb_printf(StrBuf *b, const char *fmt, ...);
char *sb_finish(StrBuf *b); /* detach buffer (caller frees) */

/* Owned list of UTF-8 strings. */
typedef struct {
    char **items;
    size_t len;
    size_t cap;
} StrList;

void sl_init(StrList *l);
void sl_free(StrList *l);
void sl_push_owned(StrList *l, char *s);      /* takes ownership */
void sl_push(StrList *l, const char *s);      /* copies */
void sl_copy_into(StrList *dst, const StrList *src);
char *sl_join(const StrList *l, const char *sep); /* caller frees */

/* UTF-8 helpers */
int utf8_decode(const char *s, uint32_t *cp);          /* bytes used, 0 at end; invalid -> U+FFFD, 1 */
int utf8_encode(uint32_t cp, char out[4]);             /* bytes used */
bool utf8_valid(const char *s);
WCHAR *utf8_to_wide(const char *s);                    /* caller frees with free() */
char *wide_to_utf8(const WCHAR *w);                    /* caller frees */

/* Unicode-space trim (Go strings.TrimSpace semantics), returns new string */
char *trim_space(const char *s);
bool unicode_is_space(uint32_t cp);

/* Go strings.ToLower (Unicode simple lowercase; multi-char folds not produced) */
void lower_inplace_utf8(char *s);                      /* returns new string buffer in place length may shrink? no: same-or-fewer bytes written into same buffer front */
char *lower_dup(const char *s);
uint32_t unicode_simple_fold(uint32_t cp);
bool equal_fold(const char *a, const char *b);
bool has_prefix(const char *s, const char *prefix);
bool has_suffix(const char *s, const char *suffix);
char *trim_suffix_dup(const char *s, const char *suffix);

/* ASCII helpers */
bool ascii_equal_fold(const char *a, const char *b);
void ascii_lower_inplace(char *s);
char *trim_space_ascii_dup(const char *s); /* internal spaces preserved; trims ASCII + unicode spaces via trim_space actually */
bool contains_any(const char *s, const char *chars);

/* Case-insensitive substring test on ASCII needle (needle already lowercase) */
bool contains_ascii_fold(const char *haystack, const char *needle_lower);

/* Split helpers producing cleaned lists (see config.c split_lines) */
StrList split_lines_clean(const char *value);

/* Time: monotonic milliseconds (deadlines), and local "15:04:05" log stamp */
int64_t now_ms(void);
void log_timestamp_now(char out[16]); /* "HH:MM:SS" */

void set_err(char *err, size_t errlen, const char *fmt, ...);
void set_err_win32(char *err, size_t errlen, const char *prefix, DWORD gle);

/* Directory of the running executable as UTF-8 (absolute). Caller frees. Returns NULL on error. */
char *exe_directory_utf8(void);

#endif
