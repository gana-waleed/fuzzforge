/*
 * baseline.h - the dumb random fuzzer used as a control. See baseline.c.
 */
#ifndef FF_BASELINE_H
#define FF_BASELINE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char **argv;
    char *out_dir;
    char **seed_dirs;
    size_t seed_dir_count;
    char *dict_path;
    uint64_t seed;
    uint64_t max_execs;
    uint64_t max_time_s;
    unsigned timeout_ms;
    unsigned mem_limit_mb;
    size_t max_input;
    bool quiet;
    bool json;
} ff_baseline_options_t;

/* Returns the number of unique crashes found. */
int ff_baseline_run(const ff_baseline_options_t *options);

#endif /* FF_BASELINE_H */
