/*
 * corpus.c - corpus storage, favored set, rarity and weighted selection.
 * See corpus.h for the scheduling ideas.
 */
#include "corpus.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "util.h"

void ff_corpus_init(ff_corpus_t *corpus, size_t map_size, bool use_time)
{
    size_t i;

    memset(corpus, 0, sizeof *corpus);
    corpus->map_size = map_size;
    corpus->use_time = use_time;
    corpus->edge_freq = ff_xcalloc(map_size, sizeof *corpus->edge_freq);
    corpus->top_rated = ff_xmalloc(map_size * sizeof *corpus->top_rated);
    for (i = 0; i < map_size; i++) {
        corpus->top_rated[i] = -1;
    }
}

void ff_corpus_free(ff_corpus_t *corpus)
{
    size_t i;

    for (i = 0; i < corpus->count; i++) {
        free(corpus->entries[i]->data);
        free(corpus->entries[i]->edges);
        free(corpus->entries[i]);
    }
    free(corpus->entries);
    free(corpus->edge_freq);
    free(corpus->top_rated);
    free(corpus->cumulative);
    memset(corpus, 0, sizeof *corpus);
}

/* What it costs to fuzz an entry once: bigger inputs take longer to run
 * and give each mutation less chance of hitting the byte that matters. */
static uint64_t ff_entry_cost(const ff_corpus_t *corpus, const ff_entry_t *entry)
{
    uint64_t len = entry->len != 0u ? entry->len : 1u;

    if (!corpus->use_time) {
        return len;
    }
    return len * (entry->exec_ns / 1000u + 1u);
}

ff_entry_t *ff_corpus_add(ff_corpus_t *corpus, const uint8_t *data, size_t len,
                          const uint8_t *trace, uint64_t exec_ns, uint32_t parent_id,
                          uint64_t found_ms, const char *origin)
{
    ff_entry_t *entry = ff_xcalloc(1, sizeof *entry);
    size_t edges = 0;
    size_t i;

    entry->data = ff_xmalloc(len);
    memcpy(entry->data, data, len);
    entry->len = len;
    entry->id = (uint32_t)corpus->count;
    entry->parent_id = parent_id;
    entry->exec_ns = exec_ns;
    entry->found_ms = found_ms;
    snprintf(entry->origin, sizeof entry->origin, "%s", origin);

    /* Index 0 is the runtime's junk slot, never a real edge. */
    for (i = 1; i < corpus->map_size; i++) {
        edges += (trace[i] != 0u);
    }
    entry->edges = ff_xmalloc(edges * sizeof *entry->edges);
    for (i = 1; i < corpus->map_size; i++) {
        if (trace[i] != 0u) {
            entry->edges[entry->edge_count++] = (uint32_t)i;
        }
    }

    if (corpus->count == corpus->cap) {
        corpus->cap = corpus->cap != 0u ? corpus->cap * 2u : 64u;
        corpus->entries = ff_xrealloc(corpus->entries, corpus->cap * sizeof *corpus->entries);
    }
    corpus->entries[corpus->count++] = entry;
    corpus->total_bytes += len;

    /* Update per-edge statistics and champions incrementally. */
    for (i = 0; i < entry->edge_count; i++) {
        uint32_t edge = entry->edges[i];
        int64_t champion = corpus->top_rated[edge];

        corpus->edge_freq[edge]++;
        if (champion < 0 ||
            ff_entry_cost(corpus, entry) < ff_entry_cost(corpus, corpus->entries[champion])) {
            corpus->top_rated[edge] = (int64_t)entry->id;
        }
    }
    if (parent_id != FF_NO_PARENT && parent_id < corpus->count) {
        corpus->entries[parent_id]->children++;
    }
    corpus->dirty = true;
    return entry;
}

/*
 * Greedy set cover over the champions (AFL's "cull_queue"): walk the edges;
 * whenever an edge is not yet covered by the favored set, add its champion
 * and mark everything the champion covers. The result covers every known
 * edge with mostly small, fast inputs.
 */
static void ff_corpus_mark_favored(ff_corpus_t *corpus)
{
    uint8_t *covered = ff_xcalloc(corpus->map_size, 1);
    size_t edge;
    size_t i;

    corpus->favored_count = 0;
    for (i = 0; i < corpus->count; i++) {
        corpus->entries[i]->favored = false;
    }
    for (edge = 0; edge < corpus->map_size; edge++) {
        ff_entry_t *champion;

        if (corpus->top_rated[edge] < 0 || covered[edge]) {
            continue;
        }
        champion = corpus->entries[corpus->top_rated[edge]];
        if (!champion->favored) {
            champion->favored = true;
            corpus->favored_count++;
        }
        for (i = 0; i < champion->edge_count; i++) {
            covered[champion->edges[i]] = 1;
        }
    }
    free(covered);
}

static void ff_corpus_compute_rarity(ff_corpus_t *corpus)
{
    size_t i;
    size_t j;

    for (i = 0; i < corpus->count; i++) {
        ff_entry_t *entry = corpus->entries[i];
        double rarity = 0.0;

        for (j = 0; j < entry->edge_count; j++) {
            rarity += 1.0 / (double)corpus->edge_freq[entry->edges[j]];
        }
        entry->rarity = rarity;
    }
}

void ff_corpus_refresh(ff_corpus_t *corpus)
{
    if (!corpus->dirty) {
        return;
    }
    ff_corpus_mark_favored(corpus);
    ff_corpus_compute_rarity(corpus);
    corpus->dirty = false;
}

double ff_corpus_weight(const ff_corpus_t *corpus, const ff_entry_t *entry)
{
    /* A small floor so an entry whose edges are all common can still be
     * picked now and then. */
    double weight = entry->rarity + 0.01;

    (void)corpus;
    if (!entry->favored) {
        weight *= 0.1; /* AFL skips non-favored entries ~90% of the time */
    }
    if (entry->times_fuzzed == 0u) {
        weight *= 2.0; /* look at new discoveries soon */
    }
    /* Diminishing returns: halve the weight after 8 picks, third it
     * after 16, ... */
    weight /= 1.0 + (double)entry->times_fuzzed / 8.0;
    return weight;
}

size_t ff_corpus_select(ff_corpus_t *corpus, ff_rng_t *rng)
{
    double total = 0.0;
    double target;
    size_t low = 0;
    size_t high;
    size_t i;

    ff_corpus_refresh(corpus);
    if (corpus->cumulative_cap < corpus->count) {
        corpus->cumulative_cap = corpus->cap;
        corpus->cumulative = ff_xrealloc(corpus->cumulative,
                                         corpus->cumulative_cap * sizeof *corpus->cumulative);
    }
    for (i = 0; i < corpus->count; i++) {
        total += ff_corpus_weight(corpus, corpus->entries[i]);
        corpus->cumulative[i] = total;
    }
    /* Binary search for the first prefix sum above a uniform target. */
    target = ff_rng_unit(rng) * total;
    high = corpus->count - 1u;
    while (low < high) {
        size_t mid = low + (high - low) / 2u;
        if (corpus->cumulative[mid] > target) {
            high = mid;
        } else {
            low = mid + 1u;
        }
    }
    corpus->entries[low]->times_fuzzed++;
    return low;
}

int ff_corpus_save_entry(const ff_entry_t *entry, const char *dir)
{
    char path[4096];

    snprintf(path, sizeof path, "%s/id_%06u", dir, entry->id);
    return ff_write_file(path, entry->data, entry->len);
}
