/*
 * util.h - small helpers used everywhere in the fuzzer: error exits,
 * checked allocation, files, time, hashing and a growable string buffer.
 */
#ifndef FF_UTIL_H
#define FF_UTIL_H

#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Print "fuzzforge: <message>" to stderr and exit(2). For errors the
 * fuzzer cannot recover from (bad arguments, out of memory). */
void ff_die(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
void ff_warn(const char *fmt, ...) __attribute__((format(printf, 1, 2)));

/* Allocation that never returns NULL: on failure the fuzzer exits. */
void *ff_xmalloc(size_t size);
void *ff_xcalloc(size_t count, size_t size);
void *ff_xrealloc(void *ptr, size_t size);
char *ff_xstrdup(const char *text);

/* Monotonic clock in nanoseconds (never jumps when the wall clock is set). */
uint64_t ff_now_ns(void);

/* Read a whole file. Returns a malloc'd buffer (NUL-terminated for
 * convenience, the NUL is not counted in *len) or NULL on error. Files
 * larger than max_len are truncated to max_len bytes. */
uint8_t *ff_read_file(const char *path, size_t max_len, size_t *len);
int ff_write_file(const char *path, const void *data, size_t len);

/* mkdir -p. Returns 0 on success (also if it already exists). */
int ff_mkdir_p(const char *path);
bool ff_is_dir(const char *path);

/* All regular files directly inside dir (or the path itself if it is a
 * file), sorted by name so runs are reproducible. Caller frees with
 * ff_free_list(). */
char **ff_list_files(const char *path, size_t *count);
void ff_free_list(char **list, size_t count);

/* FNV-1a, 64-bit: tiny, explainable, good enough for deduplication. */
uint64_t ff_hash64(const void *data, size_t len);
uint64_t ff_hash64_continue(uint64_t hash, const void *data, size_t len);
#define FF_HASH64_INIT 14695981039346656037ull

/* A growable, always NUL-terminated string. Used to build JSON and HTML. */
typedef struct {
    char *data;
    size_t len;
    size_t cap;
} ff_sbuf_t;

void ff_sb_init(ff_sbuf_t *sb);
void ff_sb_free(ff_sbuf_t *sb);
void ff_sb_append(ff_sbuf_t *sb, const char *text, size_t len);
void ff_sb_puts(ff_sbuf_t *sb, const char *text);
void ff_sb_printf(ff_sbuf_t *sb, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
/* Append text escaped for HTML (&, <, >, ", ') or for a JSON string. */
void ff_sb_html(ff_sbuf_t *sb, const char *text);
void ff_sb_json_string(ff_sbuf_t *sb, const char *text);

#endif /* FF_UTIL_H */
