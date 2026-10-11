/*
 * triage.h - turning a crash into "which bug is this?".
 *
 * A fuzzer often hits the same bug thousands of times through different
 * inputs. Saving all of them would bury the few distinct bugs, so crashes
 * are grouped by a signature computed from the sanitizer report:
 *
 *     hash( error kind, access type, UBSan source location,
 *           the top 3 meaningful stack frames )
 *
 * Addresses, pids, thread ids and sizes are deliberately left out: they
 * change from run to run while the bug stays the same. Frames are taken as
 * function names when the report is symbolized, or as module+offset when
 * it is not (the fuzzer runs with symbolize=0 for speed; an offset inside
 * a module is stable across runs even with ASLR).
 *
 * Without any sanitizer report the fallback is the signal number plus the
 * faulting pc printed by the FuzzForge runtime's own handler.
 */
#ifndef FF_TRIAGE_H
#define FF_TRIAGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define FF_MAX_FRAMES      8
#define FF_FRAME_KEY_LEN   160
#define FF_HASH_FRAMES     3 /* frames that go into the signature */

typedef struct {
    char key[FF_FRAME_KEY_LEN];     /* "func" or "module+0xoffset" */
    char pretty[FF_FRAME_KEY_LEN];  /* "func file.c:12:5" when available */
    bool system;                    /* libc/libstdc++/loader frame */
} ff_frame_t;

typedef struct {
    char tool[32];      /* "AddressSanitizer", "UndefinedBehaviorSanitizer", "signal" */
    char kind[96];      /* "heap-buffer-overflow", "SEGV", "signed integer overflow" ... */
    char access[16];    /* "READ", "WRITE" or "" */
    char location[192]; /* UBSan "file.c:12:5"; ASan SUMMARY location */
    char detail[160];   /* e.g. the exception type for uncaught C++ exceptions */
    ff_frame_t frames[FF_MAX_FRAMES];
    size_t frame_count;
    int signal;         /* terminating signal, 0 if it exited */
} ff_crash_info_t;

/* Parses a sanitizer (or runtime fallback) report. Returns true if
 * anything recognisable was found. Fields not present stay empty. */
bool ff_triage_parse(const char *report, ff_crash_info_t *info);

/* The deduplication hash. Stable for the same bug across runs. */
uint64_t ff_triage_hash(const ff_crash_info_t *info);

/* Short human-readable description, e.g.
 * "heap-buffer-overflow READ in maze_store < LLVMFuzzerTestOneInput". */
void ff_triage_summary(const ff_crash_info_t *info, char *out, size_t out_len);

#endif /* FF_TRIAGE_H */
