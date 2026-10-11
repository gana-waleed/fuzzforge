/*
 * coverage.c - bucketing and novelty detection. See coverage.h.
 *
 * Speed matters here: these loops run after every single execution. Most
 * of the map is zero for any one run, so the loops look at 8 bytes at a
 * time and skip whole zero words. memcpy() into a uint64_t is the portable
 * way to read 8 bytes without breaking C's aliasing rules; compilers turn
 * it into a single load.
 */
#include "coverage.h"

#include <string.h>

#include "util.h"

/* The definition of the buckets, written as plainly as possible. */
uint8_t ff_cov_bucket(uint8_t count)
{
    if (count == 0u)   return 0;
    if (count == 1u)   return 1;
    if (count == 2u)   return 2;
    if (count == 3u)   return 4;
    if (count <= 7u)   return 8;
    if (count <= 15u)  return 16;
    if (count <= 31u)  return 32;
    if (count <= 127u) return 64;
    return 128;
}

/* The hot loop uses a 256-entry lookup table built from ff_cov_bucket()
 * on first use: one memory read per byte instead of a chain of ifs. */
static uint8_t ff_bucket_table[256];
static int ff_bucket_table_ready;

static void ff_cov_build_table(void)
{
    unsigned count;

    for (count = 0; count < 256u; count++) {
        ff_bucket_table[count] = ff_cov_bucket((uint8_t)count);
    }
    ff_bucket_table_ready = 1;
}

static uint64_t ff_load64(const uint8_t *p)
{
    uint64_t word;

    memcpy(&word, p, sizeof word);
    return word;
}

void ff_cov_classify(uint8_t *map, size_t len)
{
    size_t i;
    size_t j;

    if (!ff_bucket_table_ready) {
        ff_cov_build_table();
    }
    for (i = 0; i < len; i += 8u) {
        if (ff_load64(map + i) == 0u) {
            continue; /* the common case: 8 edges that did not run */
        }
        for (j = i; j < i + 8u; j++) {
            map[j] = ff_bucket_table[map[j]];
        }
    }
}

/* Shared core of check/update: returns the novelty and, if update is
 * non-zero, clears the newly seen bits in virgin. */
static ff_novelty_t ff_cov_compare(uint8_t *virgin, const uint8_t *trace,
                                   size_t len, int update)
{
    ff_novelty_t result = FF_NOVEL_NONE;
    size_t i;
    size_t j;

    for (i = 0; i < len; i += 8u) {
        uint64_t cur = ff_load64(trace + i);
        uint64_t vir = ff_load64(virgin + i);

        if ((cur & vir) == 0u) {
            continue; /* nothing in these 8 edges is new */
        }
        for (j = i; j < i + 8u; j++) {
            if ((trace[j] & virgin[j]) == 0u) {
                continue;
            }
            /* A virgin byte still at 0xFF means this edge never ran. */
            if (virgin[j] == 0xffu) {
                result = FF_NOVEL_EDGE;
            } else if (result == FF_NOVEL_NONE) {
                result = FF_NOVEL_BUCKET;
            }
            if (update) {
                virgin[j] = (uint8_t)(virgin[j] & ~trace[j]);
            }
        }
        if (!update && result == FF_NOVEL_EDGE) {
            break; /* cannot get any stronger */
        }
    }
    return result;
}

ff_novelty_t ff_cov_update_virgin(uint8_t *virgin, const uint8_t *trace, size_t len)
{
    return ff_cov_compare(virgin, trace, len, 1);
}

ff_novelty_t ff_cov_check_virgin(const uint8_t *virgin, const uint8_t *trace, size_t len)
{
    /* The cast is safe: with update == 0 virgin is only read. */
    return ff_cov_compare((uint8_t *)virgin, trace, len, 0);
}

size_t ff_cov_count_covered(const uint8_t *virgin, size_t len)
{
    size_t count = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        count += (virgin[i] != 0xffu);
    }
    return count;
}

size_t ff_cov_count_nonzero(const uint8_t *trace, size_t len)
{
    size_t count = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        count += (trace[i] != 0u);
    }
    return count;
}

uint64_t ff_cov_trace_hash(const uint8_t *trace, size_t len)
{
    return ff_hash64(trace, len);
}
