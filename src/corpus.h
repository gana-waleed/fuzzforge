/*
 * corpus.h - the queue of interesting inputs and how the next one to
 * mutate is chosen ("scheduling").
 *
 * An input enters the corpus when it produced coverage no earlier input
 * produced. Each entry remembers WHICH map slots (edges) it covers, which
 * is what scheduling needs:
 *
 *   - Favored entries (AFL's "top rated" idea): for every edge, the
 *     cheapest entry that covers it (smallest len x exec time) is that
 *     edge's champion. A greedy pass then picks a small set of champions
 *     that together cover every edge seen so far. Fuzzing those first
 *     spends time on small, fast inputs without losing any coverage.
 *
 *   - Rarity (in the spirit of libFuzzer's "entropic" schedule): an edge
 *     covered by only one or two entries is the frontier of exploration.
 *     Entry weight = sum over its edges of 1 / (entries covering the edge),
 *     so inputs that reach rare code are mutated more often.
 *
 *   - Freshness: entries never fuzzed get a bonus, and the weight decays as
 *     an entry is fuzzed repeatedly, so effort spreads out over time.
 */
#ifndef FF_CORPUS_H
#define FF_CORPUS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "rng.h"

#define FF_NO_PARENT UINT32_MAX

typedef struct {
    uint8_t *data;
    size_t len;
    uint32_t id;          /* order of discovery, 0-based */
    uint32_t parent_id;   /* entry it was mutated from, or FF_NO_PARENT */
    uint64_t exec_ns;     /* run time when it was added */
    uint64_t found_ms;    /* milliseconds since the campaign started */
    uint32_t *edges;      /* map indices this input covers */
    size_t edge_count;
    uint32_t times_fuzzed; /* how often it was picked for mutation */
    uint32_t children;     /* corpus entries derived from it */
    bool det_done;         /* the deterministic stage has been run on it */
    bool favored;
    double rarity;         /* cached sum of 1/edge_freq over its edges */
    char origin[32];       /* "seed", "havoc", "splice" ... */
} ff_entry_t;

typedef struct {
    ff_entry_t **entries;
    size_t count;
    size_t cap;
    size_t map_size;
    uint32_t *edge_freq;  /* [map_size]: entries covering each edge */
    int64_t *top_rated;   /* [map_size]: champion entry per edge, -1 none */
    double *cumulative;   /* prefix sums of weights for weighted picks */
    size_t cumulative_cap;
    size_t favored_count;
    bool dirty;           /* favored set / rarity must be recomputed */
    bool use_time;        /* false in -deterministic mode: cost = len only */
    uint64_t total_bytes;
} ff_corpus_t;

void ff_corpus_init(ff_corpus_t *corpus, size_t map_size, bool use_time);
void ff_corpus_free(ff_corpus_t *corpus);

/* Adds a copy of data. trace is the CLASSIFIED coverage of this input
 * (map_size bytes): every non-zero byte is recorded as a covered edge. */
ff_entry_t *ff_corpus_add(ff_corpus_t *corpus, const uint8_t *data, size_t len,
                          const uint8_t *trace, uint64_t exec_ns, uint32_t parent_id,
                          uint64_t found_ms, const char *origin);

/* Recomputes champions, the favored set and rarity scores if needed. */
void ff_corpus_refresh(ff_corpus_t *corpus);

/* Selection weight of one entry (exposed for tests and the report). */
double ff_corpus_weight(const ff_corpus_t *corpus, const ff_entry_t *entry);

/* Weighted random choice of the next entry to fuzz. Counts the pick.
 * The corpus must not be empty. */
size_t ff_corpus_select(ff_corpus_t *corpus, ff_rng_t *rng);

/* Writes an entry to dir/id_NNNNNN (the on-disk queue). */
int ff_corpus_save_entry(const ff_entry_t *entry, const char *dir);

#endif /* FF_CORPUS_H */
