/*
 * triage.c - parsing sanitizer reports and hashing crashes. See triage.h.
 *
 * The parser is line based and forgiving: it looks for a handful of line
 * shapes and ignores everything else, because sanitizer output differs a
 * little between versions and options.
 *
 *   ==123==ERROR: AddressSanitizer: heap-buffer-overflow on address ...
 *   READ of size 1 at 0x602000000011 thread T0
 *       #0 0x55f1c4 in maze_store /src/targets/maze.c:57:5         (symbolized)
 *       #0 0x55f1c4  (/build/maze_ff+0x1058d2) (BuildId: 27823...)  (symbolize=0)
 *   SUMMARY: AddressSanitizer: heap-buffer-overflow /src/maze.c:57:5 in maze_store
 *   /src/x.c:4:91: runtime error: signed integer overflow: ...    (UBSan)
 *   FUZZFORGE: deadly signal 11 at pc 0x... (target+0x1234)        (no sanitizer)
 */
#include "triage.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#include "util.h"

/* ---- Small string helpers --------------------------------------------- */

/* Copies the next line (without '\n') into out and advances *cursor.
 * Returns false at the end of the text. Over-long lines are truncated. */
static bool ff_next_line(const char **cursor, char *out, size_t out_len)
{
    const char *p = *cursor;
    size_t n = 0;

    if (*p == '\0') {
        return false;
    }
    while (*p != '\0' && *p != '\n') {
        if (n + 1u < out_len) {
            out[n++] = *p;
        }
        p++;
    }
    out[n] = '\0';
    *cursor = (*p == '\n') ? p + 1 : p;
    return true;
}

static void ff_copy(char *dst, size_t dst_len, const char *src, size_t src_len)
{
    if (src_len >= dst_len) {
        src_len = dst_len - 1u;
    }
    memcpy(dst, src, src_len);
    dst[src_len] = '\0';
}

static const char *ff_basename(const char *path)
{
    const char *slash = strrchr(path, '/');
    return slash != NULL ? slash + 1 : path;
}

static bool ff_starts_with(const char *text, const char *prefix)
{
    return strncmp(text, prefix, strlen(prefix)) == 0;
}

/* Copies one whitespace-delimited word starting at p. */
static void ff_copy_word(char *dst, size_t dst_len, const char *p)
{
    size_t n = 0;

    while (p[n] != '\0' && !isspace((unsigned char)p[n])) {
        n++;
    }
    ff_copy(dst, dst_len, p, n);
}

/* ---- Frames ------------------------------------------------------------ */

/* Frames from these modules or functions are runtime plumbing, not the
 * program under test; they are skipped when building the signature. */
static bool ff_is_system_frame(const char *module, const char *func)
{
    static const char *const modules[] = { "libc.so", "libstdc++.so", "libgcc_s.so",
                                           "ld-linux", "libm.so", "libc++.so",
                                           "libc++abi.so" };
    static const char *const funcs[] = { "__asan_", "__asan::", "__interceptor_",
                                         "__sanitizer_", "__sanitizer::", "__ubsan_",
                                         "__ubsan::", "__libc_", "__GI_", "abort",
                                         "raise", "__pthread_kill", "pthread_kill",
                                         "gsignal", "__cxa_", "__gxx_personality",
                                         "std::terminate", "__gnu_cxx::__verbose_terminate" };
    size_t i;

    for (i = 0; module != NULL && i < sizeof modules / sizeof modules[0]; i++) {
        if (strstr(module, modules[i]) != NULL) {
            return true;
        }
    }
    for (i = 0; func != NULL && i < sizeof funcs / sizeof funcs[0]; i++) {
        if (ff_starts_with(func, funcs[i])) {
            return true;
        }
    }
    return false;
}

/*
 * Parses the part of a frame line after the pc, in one of the forms
 *     "in FUNC FILE:LINE:COL"
 *     "in FUNC (MODULE+0xOFF) (BuildId: ...)"
 *     " (MODULE+0xOFF) (BuildId: ...)"
 */
static void ff_parse_frame(const char *rest, ff_frame_t *frame)
{
    char func[FF_FRAME_KEY_LEN] = "";
    char where[FF_FRAME_KEY_LEN] = "";
    char module[FF_FRAME_KEY_LEN] = "";
    const char *p = rest;
    const char *open;

    while (*p == ' ') {
        p++;
    }
    if (ff_starts_with(p, "in ")) {
        const char *start = p + 3;
        /* C++ names contain spaces ("operator new(unsigned long)"), so the
         * function ends at the last " /" (file) or " (" (module). */
        const char *end = strstr(start, " /");
        const char *paren = strstr(start, " (");
        const char *last_space = strrchr(start, ' ');
        if (end == NULL || (paren != NULL && paren < end)) {
            end = paren;
        }
        /* A relative source path ("in f src/x.c:3:1"): split at the last
         * space if what follows looks like FILE:LINE. */
        if (end == NULL && last_space != NULL && strchr(last_space, ':') != NULL) {
            end = last_space;
        }
        if (end == NULL) {
            end = start + strlen(start);
        }
        ff_copy(func, sizeof func, start, (size_t)(end - start));
        p = end;
        while (*p == ' ') {
            p++;
        }
        if (*p != '\0' && *p != '(') {
            ff_copy_word(where, sizeof where, p); /* FILE:LINE:COL */
        }
    }
    open = strchr(p, '(');
    if (open != NULL && *p == '(') {
        const char *close = strchr(open, ')');
        if (close != NULL) {
            ff_copy(module, sizeof module, open + 1, (size_t)(close - open - 1));
        }
    }

    /* Build into locals first, then copy once into the frame. Writing the
     * frame fields directly with snprintf confuses FORTIFY, which cannot
     * prove the frame (part of the crash-info struct) does not alias the
     * arguments, and warns under -Wrestrict. */
    frame->system = ff_is_system_frame(module, func);
    if (func[0] != '\0') {
        char key[FF_FRAME_KEY_LEN];
        char pretty[FF_FRAME_KEY_LEN];
        snprintf(key, sizeof key, "%s", func);
        if (where[0] != '\0') {
            snprintf(pretty, sizeof pretty, "%s %s", func, ff_basename(where));
        } else {
            snprintf(pretty, sizeof pretty, "%s", func);
        }
        ff_copy(frame->key, sizeof frame->key, key, strlen(key));
        ff_copy(frame->pretty, sizeof frame->pretty, pretty, strlen(pretty));
    } else {
        /* "/path/to/bin+0x1234" -> "bin+0x1234" */
        const char *base = ff_basename(module);
        ff_copy(frame->key, sizeof frame->key, base, strlen(base));
        ff_copy(frame->pretty, sizeof frame->pretty, base, strlen(base));
    }
}

/* "    #3 0x55d0c0 ..." -> frame number 3 and the text after the pc. */
static bool ff_frame_line(const char *line, int *number, const char **rest)
{
    const char *p = line;
    int n = 0;

    while (*p == ' ' || *p == '\t') {
        p++;
    }
    if (*p != '#' || !isdigit((unsigned char)p[1])) {
        return false;
    }
    p++;
    while (isdigit((unsigned char)*p)) {
        n = n * 10 + (*p - '0');
        p++;
    }
    while (*p == ' ') {
        p++;
    }
    if (!ff_starts_with(p, "0x")) {
        return false;
    }
    while (*p != '\0' && *p != ' ') {
        p++; /* skip the pc itself: it changes with ASLR */
    }
    *number = n;
    *rest = p;
    return true;
}

/* ---- UBSan messages ---------------------------------------------------- */

/* Maps a UBSan message to a short, number-free kind. */
static void ff_ubsan_kind(const char *message, char *kind, size_t kind_len)
{
    static const struct {
        const char *needle;
        const char *kind;
    } table[] = {
        { "signed integer overflow", "signed-integer-overflow" },
        { "negation of", "signed-integer-overflow" },
        { "is outside the range of representable values", "float-cast-overflow" },
        { "out of bounds for type", "index-out-of-bounds" },
        { "shift exponent", "invalid-shift" },
        { "left shift of", "invalid-shift" },
        { "division by zero", "division-by-zero" },
        { "misaligned address", "misaligned-access" },
        { "null pointer", "null-pointer-use" },
        { "is not a valid value for type", "invalid-value-load" },
        { "pointer index expression", "pointer-overflow" },
        { "applying non-zero offset", "pointer-overflow" },
        { "applying zero offset to null pointer", "pointer-overflow" },
        { "implicit conversion", "implicit-conversion" },
        { "execution reached an unreachable program point", "unreachable" },
        { "reached the end of a value-returning function", "missing-return" },
    };
    size_t i;
    size_t n = 0;

    for (i = 0; i < sizeof table / sizeof table[0]; i++) {
        if (strstr(message, table[i].needle) != NULL) {
            snprintf(kind, kind_len, "%s", table[i].kind);
            return;
        }
    }
    /* Unknown message: keep the words before the first digit or quote. */
    while (message[n] != '\0' && !isdigit((unsigned char)message[n]) &&
           message[n] != '\'' && message[n] != ':') {
        n++;
    }
    while (n > 0u && message[n - 1u] == ' ') {
        n--;
    }
    ff_copy(kind, kind_len, message, n);
}

/* ---- The parser ---------------------------------------------------------- */

static void ff_parse_error_line(const char *line, ff_crash_info_t *info)
{
    const char *tools[] = { "AddressSanitizer: ", "LeakSanitizer: ",
                            "UndefinedBehaviorSanitizer: " };
    size_t i;

    for (i = 0; i < sizeof tools / sizeof tools[0]; i++) {
        const char *found = strstr(line, tools[i]);
        if (found != NULL) {
            ff_copy(info->tool, sizeof info->tool, tools[i], strlen(tools[i]) - 2u);
            ff_copy_word(info->kind, sizeof info->kind, found + strlen(tools[i]));
            return;
        }
    }
}

static void ff_parse_summary_line(const char *line, ff_crash_info_t *info)
{
    /* "SUMMARY: AddressSanitizer: heap-buffer-overflow /x/maze.c:57:5 in f" */
    const char *p = strstr(line, "Sanitizer: ");
    char kind[96];

    if (p == NULL) {
        return;
    }
    p += strlen("Sanitizer: ");
    ff_copy_word(kind, sizeof kind, p);
    /* For ASan the SUMMARY kind is the canonical short name (it says
     * "allocation-size-too-big" where the ERROR line says "requested").
     * For UBSan it only says "undefined-behavior": keep the specific one. */
    if (strcmp(info->tool, "AddressSanitizer") == 0 || info->kind[0] == '\0') {
        snprintf(info->kind, sizeof info->kind, "%s", kind);
    }
    p += strlen(kind);
    while (*p == ' ') {
        p++;
    }
    if (*p == '/' && info->location[0] == '\0') {
        char where[192];
        ff_copy_word(where, sizeof where, p);
        snprintf(info->location, sizeof info->location, "%s", ff_basename(where));
    }
}

static void ff_parse_exception_line(const char *line, ff_crash_info_t *info)
{
    /* libstdc++: terminate called after throwing an instance of 'std::out_of_range'
     * libc++:    libc++abi: terminating due to uncaught exception of type X: msg */
    const char *quote = strchr(line, '\'');

    if (strstr(line, "terminate called after throwing") != NULL && quote != NULL) {
        const char *end = strchr(quote + 1, '\'');
        char type[128];
        if (end != NULL) {
            ff_copy(type, sizeof type, quote + 1, (size_t)(end - quote - 1));
            snprintf(info->detail, sizeof info->detail, "uncaught exception %s", type);
        }
    } else if (strstr(line, "uncaught exception of type ") != NULL) {
        const char *type = strstr(line, "of type ") + strlen("of type ");
        size_t n = strcspn(type, ":");
        char name[128];
        ff_copy(name, sizeof name, type, n);
        snprintf(info->detail, sizeof info->detail, "uncaught exception %s", name);
    } else if (strstr(line, "terminate called without an active exception") != NULL) {
        snprintf(info->detail, sizeof info->detail, "terminate without exception");
    }
}

static void ff_parse_fallback_line(const char *line, ff_crash_info_t *info)
{
    /* "FUZZFORGE: deadly signal 11 at pc 0x... (target+0x1234)" */
    int sig = 0;
    const char *open = strrchr(line, '(');
    const char *close = strrchr(line, ')');

    if (sscanf(line, "FUZZFORGE: deadly signal %d", &sig) != 1) {
        return;
    }
    snprintf(info->tool, sizeof info->tool, "signal");
    snprintf(info->kind, sizeof info->kind, "signal-%d", sig);
    info->signal = sig;
    if (open != NULL && close != NULL && close > open && info->frame_count == 0u) {
        ff_frame_t *frame = &info->frames[info->frame_count++];
        ff_copy(frame->key, sizeof frame->key, open + 1, (size_t)(close - open - 1));
        snprintf(frame->pretty, sizeof frame->pretty, "%s", frame->key);
        frame->system = false;
    }
}

bool ff_triage_parse(const char *report, ff_crash_info_t *info)
{
    const char *cursor = report;
    char line[1024];
    bool in_stack = false;
    bool stack_done = false;

    memset(info, 0, sizeof *info);
    if (report == NULL) {
        return false;
    }
    while (ff_next_line(&cursor, line, sizeof line)) {
        const char *runtime_error = strstr(line, ": runtime error: ");
        const char *rest;
        int number;

        if (strstr(line, "ERROR: ") != NULL && strstr(line, "Sanitizer: ") != NULL &&
            info->tool[0] == '\0') {
            ff_parse_error_line(line, info);
        } else if (runtime_error != NULL && info->tool[0] == '\0') {
            char where[192];
            snprintf(info->tool, sizeof info->tool, "UndefinedBehaviorSanitizer");
            ff_copy(where, sizeof where, line, (size_t)(runtime_error - line));
            snprintf(info->location, sizeof info->location, "%s", ff_basename(where));
            ff_ubsan_kind(runtime_error + strlen(": runtime error: "), info->kind,
                          sizeof info->kind);
        } else if (ff_starts_with(line, "SUMMARY: ")) {
            ff_parse_summary_line(line, info);
        } else if (ff_starts_with(line, "FUZZFORGE: deadly signal")) {
            ff_parse_fallback_line(line, info);
        } else if (info->access[0] == '\0' &&
                   (ff_starts_with(line, "READ of size") || ff_starts_with(line, "WRITE of size"))) {
            ff_copy_word(info->access, sizeof info->access, line);
        } else if (info->access[0] == '\0' && strstr(line, "The signal is caused by a ") != NULL) {
            ff_copy_word(info->access, sizeof info->access,
                         strstr(line, "caused by a ") + strlen("caused by a "));
        } else if (strstr(line, "terminate") != NULL) {
            ff_parse_exception_line(line, info);
        }

        /* Only the FIRST stack trace describes the crash; later ones say
         * where memory was allocated or freed. */
        if (!stack_done && ff_frame_line(line, &number, &rest)) {
            if (number == 0 && in_stack) {
                stack_done = true;
                continue;
            }
            in_stack = true;
            if (info->frame_count < FF_MAX_FRAMES) {
                ff_parse_frame(rest, &info->frames[info->frame_count++]);
            }
        } else if (in_stack && line[0] == '\0') {
            stack_done = true;
        }
    }
    return info->tool[0] != '\0' || info->detail[0] != '\0' || info->frame_count != 0u;
}

uint64_t ff_triage_hash(const ff_crash_info_t *info)
{
    static const uint8_t separator = 0xff;
    uint64_t hash = FF_HASH64_INIT;
    size_t used = 0;
    size_t i;

    hash = ff_hash64_continue(hash, info->tool, strlen(info->tool));
    hash = ff_hash64_continue(hash, &separator, 1);
    hash = ff_hash64_continue(hash, info->kind, strlen(info->kind));
    hash = ff_hash64_continue(hash, &separator, 1);
    hash = ff_hash64_continue(hash, info->access, strlen(info->access));
    hash = ff_hash64_continue(hash, &separator, 1);
    hash = ff_hash64_continue(hash, info->detail, strlen(info->detail));
    hash = ff_hash64_continue(hash, &separator, 1);
    /* UBSan: the check site IS the bug. ASan's SUMMARY location only exists
     * in symbolized reports, so it is left out to keep hashes comparable. */
    if (strcmp(info->tool, "UndefinedBehaviorSanitizer") == 0) {
        hash = ff_hash64_continue(hash, info->location, strlen(info->location));
    }
    /* Without any report (plain signal) the signal number distinguishes. */
    if (info->tool[0] == '\0' || strcmp(info->tool, "signal") == 0) {
        hash = ff_hash64_continue(hash, &info->signal, sizeof info->signal);
    }
    for (i = 0; i < info->frame_count && used < FF_HASH_FRAMES; i++) {
        if (info->frames[i].system) {
            continue;
        }
        hash = ff_hash64_continue(hash, &separator, 1);
        hash = ff_hash64_continue(hash, info->frames[i].key, strlen(info->frames[i].key));
        used++;
    }
    return hash;
}

void ff_triage_summary(const ff_crash_info_t *info, char *out, size_t out_len)
{
    ff_sbuf_t sb;
    size_t used = 0;
    size_t i;

    ff_sb_init(&sb);
    ff_sb_puts(&sb, info->kind[0] != '\0' ? info->kind : "crash");
    if (info->access[0] != '\0') {
        ff_sb_printf(&sb, " %s", info->access);
    }
    if (info->detail[0] != '\0') {
        ff_sb_printf(&sb, " (%s)", info->detail);
    }
    if (info->location[0] != '\0') {
        ff_sb_printf(&sb, " at %s", info->location);
    }
    for (i = 0; i < info->frame_count && used < FF_HASH_FRAMES; i++) {
        if (info->frames[i].system) {
            continue;
        }
        ff_sb_puts(&sb, used == 0u ? " in " : " < ");
        ff_sb_puts(&sb, info->frames[i].pretty);
        used++;
    }
    snprintf(out, out_len, "%s", sb.data);
    ff_sb_free(&sb);
}
