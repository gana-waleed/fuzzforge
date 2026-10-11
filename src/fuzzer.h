/*
 * fuzzer.h - the main fuzzing loop and everything it owns.
 *
 * ff_fuzzer_t gathers the executor, corpus, mutator, dictionaries, the RNG
 * and the crash list, plus the virgin coverage map and the running stats.
 * One call to ff_fuzzer_run() loads the seeds, then loops: pick an input,
 * mutate it, run it, and keep it if it is new or crashing - until the time
 * or execution budget runs out (or Ctrl-C).
 */
#ifndef FF_FUZZER_H
#define FF_FUZZER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "corpus.h"
#include "dict.h"
#include "executor.h"
#include "mutate.h"
#include "rng.h"

typedef struct {
    uint64_t hash;            /* triage signature */
    char summary[256];        /* human-readable one-liner */
    char status[64];          /* exit/signal description */
    size_t input_len;
    uint64_t first_found_ms;  /* when this bug was first seen */
    uint64_t count;           /* inputs that reproduced it */
    char filename[128];       /* saved reproducer basename */
    bool is_timeout;
} ff_crash_bucket_t;

/* A point on the "edges covered over time" curve, for the plot. */
typedef struct {
    uint64_t time_ms;
    uint64_t execs;
    uint32_t edges;
    uint32_t corpus;
    uint32_t crashes;
} ff_cov_point_t;

typedef struct {
    /* Inputs. */
    char **argv;
    char *out_dir;
    char **seed_dirs;
    size_t seed_dir_count;
    char *dict_path;
    uint64_t seed;
    uint64_t max_execs;       /* 0 = unlimited */
    uint64_t max_time_s;      /* 0 = unlimited */
    unsigned timeout_ms;
    unsigned mem_limit_mb;
    bool cmp_tokens;
    bool quiet;               /* no live status line (CI / tests) */
    bool json;                /* write stats.json */
    bool html;                /* write report.html */
    size_t max_input;         /* cap on test-case size */
    bool deterministic_cost;  /* ignore exec time in scheduling */
} ff_fuzz_options_t;

typedef struct {
    ff_fuzz_options_t opt;
    ff_executor_t exec;
    ff_corpus_t corpus;
    ff_mutator_t mutator;
    ff_rng_t rng;
    ff_dict_t user_dict;
    ff_dict_t auto_dict;
    uint8_t *virgin;          /* per-edge unseen bucket bits */
    uint8_t *scratch;         /* mutation work buffer (opt.max_input) */
    uint8_t *trace;           /* classified copy of the last run's map */

    ff_crash_bucket_t *crashes;
    size_t crash_count;
    size_t crash_cap;

    ff_cov_point_t *timeline;
    size_t timeline_count;
    size_t timeline_cap;

    /* Stats. */
    uint64_t start_ns;
    uint64_t total_execs;
    uint64_t total_crashes;   /* including duplicates */
    uint64_t last_new_path_ms;
    uint64_t last_auto_tokens;
    uint32_t edges_covered;
    uint64_t cycles;          /* times the whole corpus was gone through */
    uint64_t exec_timeouts;
    uint64_t big_inputs;
    volatile int stop;        /* set by SIGINT/SIGALRM */
} ff_fuzzer_t;

/* Runs a whole campaign. Returns the number of UNIQUE crashes found. */
int ff_fuzzer_run(const ff_fuzz_options_t *options);

/* The dumb baseline (src/baseline.c) reuses these to stay honest: the same
 * executor, corpus-free, same crash triage and output layout. */
void ff_fuzzer_write_reports(ff_fuzzer_t *fz, bool final);
void ff_fuzzer_handle_crash(ff_fuzzer_t *fz, const uint8_t *data, size_t len,
                            ff_run_result_t result);

#endif /* FF_FUZZER_H */
