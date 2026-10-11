/*
 * coverage.h - turning raw edge counters into "is this input interesting?".
 *
 * After every run the shared map holds one saturating 8-bit hit counter per
 * edge. Two steps decide whether the input taught us something new:
 *
 *   1. Bucketing (ff_cov_classify): exact counts are too fine-grained -
 *      a loop running 41 instead of 40 times is not new behaviour, but 1 vs
 *      2 vs 4-7 iterations often is. So each count becomes one bit:
 *
 *          hits:   0  1  2  3  4-7  8-15  16-31  32-127  128+
 *          bit:    -  1  2  4   8    16    32     64     128
 *
 *   2. Novelty (ff_cov_update_virgin): a "virgin" map remembers, per edge,
 *      which bucket bits have NOT been seen yet (all 0xFF at the start).
 *      A run is novel if it sets a bit that is still virgin; the bits are
 *      then cleared so the same behaviour never counts twice.
 */
#ifndef FF_COVERAGE_H
#define FF_COVERAGE_H

#include <stddef.h>
#include <stdint.h>

/* Bucket bit for one raw hit count (the table above). */
uint8_t ff_cov_bucket(uint8_t count);

typedef enum {
    FF_NOVEL_NONE = 0,   /* nothing new */
    FF_NOVEL_BUCKET = 1, /* a known edge ran a new number of times */
    FF_NOVEL_EDGE = 2    /* an edge that never ran before */
} ff_novelty_t;

/* Replace every raw count in map[0..len) with its bucket bit, in place.
 * len must be a multiple of 8. */
void ff_cov_classify(uint8_t *map, size_t len);

/* Compare a CLASSIFIED trace with the virgin map, clear the newly seen
 * bits in virgin, and report the strongest kind of novelty found. */
ff_novelty_t ff_cov_update_virgin(uint8_t *virgin, const uint8_t *trace, size_t len);

/* Same test without modifying virgin. */
ff_novelty_t ff_cov_check_virgin(const uint8_t *virgin, const uint8_t *trace, size_t len);

/* Edges ever covered according to a virgin map: bytes no longer 0xFF. */
size_t ff_cov_count_covered(const uint8_t *virgin, size_t len);

/* Non-zero bytes in a trace (edges hit by one run). */
size_t ff_cov_count_nonzero(const uint8_t *trace, size_t len);

/* Hash of a classified trace: equal hashes mean "same path". */
uint64_t ff_cov_trace_hash(const uint8_t *trace, size_t len);

#endif /* FF_COVERAGE_H */
