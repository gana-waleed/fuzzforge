/*
 * rng.h - the fuzzer's pseudo-random number generator.
 *
 * Every random decision (which input to fuzz, which mutation, where) comes
 * from ONE seeded generator, so a run can be repeated exactly by passing
 * the same -seed. That is what makes a fuzzing bug report reproducible and
 * what lets the end-to-end test assert an exact number of executions.
 *
 * Algorithm: xoshiro256** (Blackman & Vigna, 2018) - 256 bits of state,
 * fast, and statistically strong for simulation. It is NOT a cryptographic
 * generator, which a fuzzer does not need.
 */
#ifndef FF_RNG_H
#define FF_RNG_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint64_t s[4];
} ff_rng_t;

/* Expands a 64-bit seed into the 256-bit state with splitmix64, as the
 * xoshiro authors recommend (a state of all zeros would be stuck). */
void ff_rng_seed(ff_rng_t *rng, uint64_t seed);

uint64_t ff_rng_next(ff_rng_t *rng);

/* Uniform integer in [0, limit). limit must be > 0. Unbiased: plain
 * "next() % limit" would favour small values when limit is not a power of
 * two, so values from the biased tail are rejected and redrawn. */
uint64_t ff_rng_below(ff_rng_t *rng, uint64_t limit);

/* true with probability percent/100. */
bool ff_rng_chance(ff_rng_t *rng, unsigned percent);

/* Uniform double in [0, 1). */
double ff_rng_unit(ff_rng_t *rng);

#endif /* FF_RNG_H */
