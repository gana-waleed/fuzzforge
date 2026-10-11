/*
 * mutate.h - the mutation engine: how a known input becomes a new one.
 *
 * Every mutator edits buf[0..len) in place and returns the new length. The
 * one hard rule: a mutator never writes at or beyond buf[cap]. Operations
 * that would grow the input past cap are skipped (the length is returned
 * unchanged), and the unit tests check this with guard bytes and ASan.
 *
 * Mutators, from smallest to largest change:
 *   bit flip, random byte, arithmetic (+/- 1..35 on 8/16/32-bit values in
 *   either byte order), "interesting" values (0, -1, INT_MAX, 2^n
 *   boundaries...), block delete / insert / duplicate / overwrite,
 *   dictionary tokens (user and auto), and splicing two corpus entries.
 *
 * Havoc stacks several of them (2 to 64) in one go: many bugs need two
 * independent changes at once, which single mutations never produce.
 */
#ifndef FF_MUTATE_H
#define FF_MUTATE_H

#include <stddef.h>
#include <stdint.h>

#include "dict.h"
#include "rng.h"

typedef enum {
    FF_MUT_BITFLIP,
    FF_MUT_RANDOM_BYTE,
    FF_MUT_ARITH8,
    FF_MUT_ARITH16,
    FF_MUT_ARITH32,
    FF_MUT_INTERESTING8,
    FF_MUT_INTERESTING16,
    FF_MUT_INTERESTING32,
    FF_MUT_DELETE_BLOCK,
    FF_MUT_INSERT_BLOCK,
    FF_MUT_DUPLICATE_BLOCK,
    FF_MUT_OVERWRITE_BLOCK,
    FF_MUT_DICT_INSERT,
    FF_MUT_DICT_OVERWRITE,
    FF_MUT_AUTO_INSERT,
    FF_MUT_AUTO_OVERWRITE,
    FF_MUT_SPLICE, /* only applied by ff_mutate_splice() */
    FF_MUT_COUNT
} ff_mut_op_t;

/* Arithmetic mutations add or subtract at most this much (AFL's value:
 * enough to step over small length and counter fields). */
#define FF_ARITH_MAX 35u

typedef struct {
    ff_rng_t *rng;
    const ff_dict_t *user_dict; /* may be NULL or empty */
    const ff_dict_t *auto_dict; /* may be NULL or empty */
    /* How many times each operator was applied by the LAST havoc or splice
     * call. The fuzzer credits these operators when the result turns out
     * to be interesting, which feeds the "which mutators work" report. */
    uint32_t last_ops[FF_MUT_COUNT];
} ff_mutator_t;

void ff_mutator_init(ff_mutator_t *m, ff_rng_t *rng, const ff_dict_t *user_dict,
                     const ff_dict_t *auto_dict);

/* Apply one specific operator. Returns the new length (equal to len when
 * the operator does not apply, e.g. deleting from a 1-byte input). */
size_t ff_mutate_one(ff_mutator_t *m, ff_mut_op_t op, uint8_t *buf, size_t len, size_t cap);

/* Havoc: 2^(1..6) randomly chosen operators applied one after another. */
size_t ff_mutate_havoc(ff_mutator_t *m, uint8_t *buf, size_t len, size_t cap);

/* Splice: keep a random-length prefix of buf and append the tail of
 * another corpus entry from a random split point. Recombining two inputs
 * that each reached different code can reach both. */
size_t ff_mutate_splice(ff_mutator_t *m, uint8_t *buf, size_t len, size_t cap,
                        const uint8_t *other, size_t other_len);

const char *ff_mut_op_name(ff_mut_op_t op);

#endif /* FF_MUTATE_H */
