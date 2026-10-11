/*
 * util.c - see util.h.
 */
#define _POSIX_C_SOURCE 200809L

#include "util.h"

#include <dirent.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>

void ff_die(const char *fmt, ...)
{
    va_list args;

    fputs("fuzzforge: ", stderr);
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
    exit(2);
}

void ff_warn(const char *fmt, ...)
{
    va_list args;

    fputs("fuzzforge: warning: ", stderr);
    va_start(args, fmt);
    vfprintf(stderr, fmt, args);
    va_end(args);
    fputc('\n', stderr);
}

void *ff_xmalloc(size_t size)
{
    void *ptr = malloc(size != 0u ? size : 1u);

    if (ptr == NULL) {
        ff_die("out of memory (%zu bytes)", size);
    }
    return ptr;
}

void *ff_xcalloc(size_t count, size_t size)
{
    void *ptr = calloc(count != 0u ? count : 1u, size != 0u ? size : 1u);

    if (ptr == NULL) {
        ff_die("out of memory (%zu x %zu bytes)", count, size);
    }
    return ptr;
}

void *ff_xrealloc(void *ptr, size_t size)
{
    void *bigger = realloc(ptr, size != 0u ? size : 1u);

    if (bigger == NULL) {
        ff_die("out of memory (%zu bytes)", size);
    }
    return bigger;
}

char *ff_xstrdup(const char *text)
{
    size_t len = strlen(text);
    char *copy = ff_xmalloc(len + 1u);

    memcpy(copy, text, len + 1u);
    return copy;
}

uint64_t ff_now_ns(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

uint8_t *ff_read_file(const char *path, size_t max_len, size_t *len)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data;
    size_t used = 0;
    size_t cap = 4096;

    if (file == NULL) {
        return NULL;
    }
    data = ff_xmalloc(cap + 1u);
    for (;;) {
        size_t want;
        size_t got;

        if (used == cap) {
            cap *= 2u;
            data = ff_xrealloc(data, cap + 1u);
        }
        want = cap - used;
        if (want > max_len - used) {
            want = max_len - used;
        }
        if (want == 0u) {
            break; /* reached max_len: the rest is truncated */
        }
        got = fread(data + used, 1, want, file);
        used += got;
        if (got < want) {
            break;
        }
    }
    if (ferror(file)) {
        fclose(file);
        free(data);
        return NULL;
    }
    fclose(file);
    data[used] = '\0';
    *len = used;
    return data;
}

int ff_write_file(const char *path, const void *data, size_t len)
{
    FILE *file = fopen(path, "wb");
    int ok;

    if (file == NULL) {
        return -1;
    }
    ok = (len == 0u || fwrite(data, 1, len, file) == len);
    ok = (fclose(file) == 0) && ok;
    return ok ? 0 : -1;
}

int ff_mkdir_p(const char *path)
{
    char buffer[4096];
    size_t len = strlen(path);
    size_t i;

    if (len == 0u || len >= sizeof buffer) {
        return -1;
    }
    memcpy(buffer, path, len + 1u);
    /* Create each prefix ending at a '/', then the full path. */
    for (i = 1; i <= len; i++) {
        if (buffer[i] == '/' || buffer[i] == '\0') {
            char saved = buffer[i];
            buffer[i] = '\0';
            if (mkdir(buffer, 0755) != 0 && errno != EEXIST) {
                return -1;
            }
            buffer[i] = saved;
        }
    }
    return ff_is_dir(path) ? 0 : -1;
}

bool ff_is_dir(const char *path)
{
    struct stat st;

    return stat(path, &st) == 0 && S_ISDIR(st.st_mode);
}

static int ff_compare_strings(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

char **ff_list_files(const char *path, size_t *count)
{
    struct stat st;
    char **list = NULL;
    size_t used = 0;
    size_t cap = 0;
    DIR *dir;
    struct dirent *entry;

    *count = 0;
    if (stat(path, &st) != 0) {
        return NULL;
    }
    if (!S_ISDIR(st.st_mode)) {
        list = ff_xmalloc(sizeof *list);
        list[0] = ff_xstrdup(path);
        *count = 1;
        return list;
    }
    dir = opendir(path);
    if (dir == NULL) {
        return NULL;
    }
    while ((entry = readdir(dir)) != NULL) {
        char child[4096];

        if (entry->d_name[0] == '.') {
            continue; /* hidden files and . / .. */
        }
        snprintf(child, sizeof child, "%s/%s", path, entry->d_name);
        if (stat(child, &st) != 0 || !S_ISREG(st.st_mode)) {
            continue;
        }
        if (used == cap) {
            cap = cap != 0u ? cap * 2u : 64u;
            list = ff_xrealloc(list, cap * sizeof *list);
        }
        list[used++] = ff_xstrdup(child);
    }
    closedir(dir);
    if (used > 1u) {
        qsort(list, used, sizeof *list, ff_compare_strings);
    }
    *count = used;
    return list;
}

void ff_free_list(char **list, size_t count)
{
    size_t i;

    for (i = 0; i < count; i++) {
        free(list[i]);
    }
    free(list);
}

uint64_t ff_hash64_continue(uint64_t hash, const void *data, size_t len)
{
    const uint8_t *bytes = data;
    size_t i;

    for (i = 0; i < len; i++) {
        hash ^= bytes[i];
        hash *= 1099511628211ull; /* FNV 64-bit prime */
    }
    return hash;
}

uint64_t ff_hash64(const void *data, size_t len)
{
    return ff_hash64_continue(FF_HASH64_INIT, data, len);
}

/* ---- String buffer ---------------------------------------------------- */

void ff_sb_init(ff_sbuf_t *sb)
{
    sb->cap = 256;
    sb->len = 0;
    sb->data = ff_xmalloc(sb->cap);
    sb->data[0] = '\0';
}

void ff_sb_free(ff_sbuf_t *sb)
{
    free(sb->data);
    sb->data = NULL;
    sb->len = sb->cap = 0;
}

void ff_sb_append(ff_sbuf_t *sb, const char *text, size_t len)
{
    if (sb->len + len + 1u > sb->cap) {
        while (sb->len + len + 1u > sb->cap) {
            sb->cap *= 2u;
        }
        sb->data = ff_xrealloc(sb->data, sb->cap);
    }
    memcpy(sb->data + sb->len, text, len);
    sb->len += len;
    sb->data[sb->len] = '\0';
}

void ff_sb_puts(ff_sbuf_t *sb, const char *text)
{
    ff_sb_append(sb, text, strlen(text));
}

void ff_sb_printf(ff_sbuf_t *sb, const char *fmt, ...)
{
    va_list args;
    int needed;

    va_start(args, fmt);
    needed = vsnprintf(NULL, 0, fmt, args);
    va_end(args);
    if (needed < 0) {
        return;
    }
    if (sb->len + (size_t)needed + 1u > sb->cap) {
        while (sb->len + (size_t)needed + 1u > sb->cap) {
            sb->cap *= 2u;
        }
        sb->data = ff_xrealloc(sb->data, sb->cap);
    }
    va_start(args, fmt);
    vsnprintf(sb->data + sb->len, sb->cap - sb->len, fmt, args);
    va_end(args);
    sb->len += (size_t)needed;
}

void ff_sb_html(ff_sbuf_t *sb, const char *text)
{
    for (; *text != '\0'; text++) {
        switch (*text) {
        case '&':  ff_sb_puts(sb, "&amp;");  break;
        case '<':  ff_sb_puts(sb, "&lt;");   break;
        case '>':  ff_sb_puts(sb, "&gt;");   break;
        case '"':  ff_sb_puts(sb, "&quot;"); break;
        case '\'': ff_sb_puts(sb, "&#39;");  break;
        default:   ff_sb_append(sb, text, 1); break;
        }
    }
}

void ff_sb_json_string(ff_sbuf_t *sb, const char *text)
{
    ff_sb_puts(sb, "\"");
    for (; *text != '\0'; text++) {
        unsigned char c = (unsigned char)*text;
        if (c == '"' || c == '\\') {
            char escaped[2] = { '\\', (char)c };
            ff_sb_append(sb, escaped, 2);
        } else if (c == '\n') {
            ff_sb_puts(sb, "\\n");
        } else if (c < 0x20u || c == 0x7fu) {
            ff_sb_printf(sb, "\\u%04x", c);
        } else {
            ff_sb_append(sb, text, 1);
        }
    }
    ff_sb_puts(sb, "\"");
}
