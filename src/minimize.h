/*
 * minimize.h - the cmin and tmin sub-commands.
 *
 * cmin (corpus minimisation): from a big corpus, keep the smallest set of
 * files that together still cover every edge the whole set covered. A
 * collected corpus is full of inputs that cover the same code; a minimised
 * one fuzzes just as deep but far faster.
 *
 * tmin (test-case minimisation): shrink ONE crashing input while it still
 * triggers the SAME crash (same triage hash). A 50 KB random blob that
 * crashes is useless as a bug report; the 12 bytes that matter are not.
 */
#ifndef FF_MINIMIZE_H
#define FF_MINIMIZE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char **argv;          /* target command line */
    char *input;          /* corpus dir (cmin) or crash file (tmin) */
    char *output;         /* output dir (cmin) or output file (tmin) */
    unsigned timeout_ms;
    unsigned mem_limit_mb;
    size_t max_input;
    bool quiet;
} ff_min_options_t;

/* Returns 0 on success, non-zero on error. */
int ff_cmin_run(const ff_min_options_t *options);
int ff_tmin_run(const ff_min_options_t *options);

#endif /* FF_MINIMIZE_H */
