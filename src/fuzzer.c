/*
 * fuzzer.c - the coverage-guided fuzzing loop. See fuzzer.h.
 *
 * The loop is small on purpose:
 *   1. pick a corpus entry (weighted by rarity and freshness);
 *   2. copy it, apply havoc (or splice with another entry);
 *   3. run it through the fork server;
 *   4. classify the coverage; keep the input if it is new; save it if it
 *      crashed;
 *   5. periodically harvest auto-dictionary tokens and update the UI.
 *
 * Everything that could differ between runs flows from one seeded RNG, so a
 * campaign with the same -seed and budget does the same work every time.
 */
#define _POSIX_C_SOURCE 200809L

#include "fuzzer.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "coverage.h"
#include "triage.h"
#include "ui.h"
#include "util.h"

/* How often (in executions) to do periodic housekeeping: refresh the
 * favored set, harvest auto-tokens, record a timeline point, redraw the UI.
 * A power of two so the test "exec_count & (N-1)" is a cheap mask. */
#define FF_HOUSEKEEP_EXECS 512u

/* Ctrl-C handling: a flag the loop checks, set through a single global
 * because a signal handler cannot be given a user pointer. */
static volatile sig_atomic_t ff_interrupted;

static void ff_on_signal(int sig)
{
    (void)sig;
    ff_interrupted = 1;
}

static void ff_install_signals(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_handler = ff_on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGALRM, &sa, NULL);
}

static uint64_t ff_elapsed_ms(const ff_fuzzer_t *fz)
{
    return (ff_now_ns() - fz->start_ns) / 1000000ull;
}

/* ---- Coverage bookkeeping --------------------------------------------- */

/* Classifies the executor's raw map into fz->trace and reports novelty
 * against the virgin map (updating it). */
static ff_novelty_t ff_process_coverage(ff_fuzzer_t *fz)
{
    size_t used = fz->exec.map_used;

    memcpy(fz->trace, fz->exec.shm->map, used);
    ff_cov_classify(fz->trace, used);
    return ff_cov_update_virgin(fz->virgin, fz->trace, used);
}

/* ---- Crashes ----------------------------------------------------------- */

static ff_crash_bucket_t *ff_find_bucket(ff_fuzzer_t *fz, uint64_t hash)
{
    size_t i;

    for (i = 0; i < fz->crash_count; i++) {
        if (fz->crashes[i].hash == hash) {
            return &fz->crashes[i];
        }
    }
    return NULL;
}

void ff_fuzzer_handle_crash(ff_fuzzer_t *fz, const uint8_t *data, size_t len,
                            ff_run_result_t result)
{
    char report[65536];
    ff_crash_info_t info;
    uint64_t hash;
    ff_crash_bucket_t *bucket;
    char status[64];
    char dir[4096];
    char path[4240];

    fz->total_crashes++;
    ff_exec_read_stderr(&fz->exec, report, sizeof report);
    ff_exec_describe_status(fz->exec.last_status, status, sizeof status);

    if (result == FF_RUN_TIMEOUT) {
        /* Timeouts are grouped as one "bucket" regardless of where: a hang
         * rarely has a stack trace and is usually one underlying problem. */
        hash = 0x7144454144u; /* a single bucket for all timeouts */
        memset(&info, 0, sizeof info);
    } else {
        ff_triage_parse(report, &info);
        hash = ff_triage_hash(&info);
    }

    bucket = ff_find_bucket(fz, hash);
    if (bucket != NULL) {
        bucket->count++;
        return; /* a bug we already have: just count it */
    }

    if (fz->crash_count == fz->crash_cap) {
        fz->crash_cap = fz->crash_cap != 0u ? fz->crash_cap * 2u : 16u;
        fz->crashes = ff_xrealloc(fz->crashes, fz->crash_cap * sizeof *fz->crashes);
    }
    bucket = &fz->crashes[fz->crash_count++];
    memset(bucket, 0, sizeof *bucket);
    bucket->hash = hash;
    bucket->count = 1;
    bucket->input_len = len;
    bucket->first_found_ms = ff_elapsed_ms(fz);
    bucket->is_timeout = (result == FF_RUN_TIMEOUT);
    snprintf(bucket->status, sizeof bucket->status, "%s", status);
    if (result == FF_RUN_TIMEOUT) {
        snprintf(bucket->summary, sizeof bucket->summary, "timeout (>= %u ms)",
                 fz->opt.timeout_ms);
    } else {
        ff_triage_summary(&info, bucket->summary, sizeof bucket->summary);
    }

    /* Save the reproducer and its report next to each other. */
    snprintf(dir, sizeof dir, "%s/crashes", fz->opt.out_dir);
    ff_mkdir_p(dir);
    snprintf(bucket->filename, sizeof bucket->filename, "%s-%016llx",
             result == FF_RUN_TIMEOUT ? "timeout" : "crash", (unsigned long long)hash);
    snprintf(path, sizeof path, "%s/%s", dir, bucket->filename);
    ff_write_file(path, data, len);
    if (report[0] != '\0') {
        char report_path[4260];
        snprintf(report_path, sizeof report_path, "%s/%s.txt", dir, bucket->filename);
        ff_write_file(report_path, report, strlen(report));
    }

    if (!fz->opt.quiet) {
        ff_ui_event(fz->crash_count == 1u, "%s #%zu: %s  [%s]  (%zu bytes, saved %s)",
                    result == FF_RUN_TIMEOUT ? "TIMEOUT" : "CRASH", fz->crash_count,
                    bucket->summary, bucket->status, len, bucket->filename);
    }
}

/* ---- Auto-dictionary --------------------------------------------------- */

/* Copies new comparison tokens the runtime recorded into the auto-dict.
 * For integer tokens, both byte orders are added so a big-endian magic is
 * matched too. */
static void ff_harvest_tokens(ff_fuzzer_t *fz)
{
    ff_shared_t *shm = fz->exec.shm;
    size_t i;

    if (!fz->opt.cmp_tokens) {
        return;
    }
    for (i = 0; i < FF_TOKEN_SLOTS; i++) {
        ff_token_slot_t *slot = &shm->tokens[i];
        uint8_t len = slot->len;

        if (len == 0u || len > FF_TOKEN_MAX) {
            continue;
        }
        ff_dict_add(&fz->auto_dict, slot->data, len);
        if (slot->kind == FF_TOKEN_KIND_INT) {
            uint8_t swapped[FF_TOKEN_MAX];
            size_t j;
            for (j = 0; j < len; j++) {
                swapped[j] = slot->data[len - 1u - j];
            }
            ff_dict_add(&fz->auto_dict, swapped, len);
        }
    }
    fz->last_auto_tokens = fz->auto_dict.count;
}

/* ---- Running one input through the whole pipeline ---------------------- */

/* Runs data[0..len); records coverage, corpus membership and crashes.
 * parent_id is the corpus entry it came from (FF_NO_PARENT for seeds). */
static bool ff_submit(ff_fuzzer_t *fz, const uint8_t *data, size_t len, uint32_t parent_id,
                      const char *origin)
{
    ff_run_result_t result;
    ff_novelty_t novelty;
    bool kept = false;

    if (len > fz->opt.max_input) {
        len = fz->opt.max_input;
        fz->big_inputs++;
    }
    result = ff_exec_run(&fz->exec, data, len);
    fz->total_execs++;
    if (result == FF_RUN_ERROR) {
        return false;
    }
    if (result == FF_RUN_TIMEOUT) {
        fz->exec_timeouts++;
        ff_fuzzer_handle_crash(fz, data, len, result);
        return false;
    }

    novelty = ff_process_coverage(fz);
    if (result == FF_RUN_CRASH) {
        ff_fuzzer_handle_crash(fz, data, len, result);
        /* A crashing input is not added to the corpus: its path ends in a
         * crash, so mutating it mostly re-finds the same crash. */
        return false;
    }
    if (novelty != FF_NOVEL_NONE) {
        ff_entry_t *added = ff_corpus_add(&fz->corpus, data, len, fz->trace,
                                          fz->exec.last_exec_ns, parent_id,
                                          ff_elapsed_ms(fz), origin);
        char dir[4096];
        snprintf(dir, sizeof dir, "%s/queue", fz->opt.out_dir);
        ff_mkdir_p(dir);
        ff_corpus_save_entry(added, dir); /* persist the queue as it grows */
        fz->edges_covered = (uint32_t)ff_cov_count_covered(fz->virgin, fz->exec.map_used);
        fz->last_new_path_ms = ff_elapsed_ms(fz);
        kept = true;
    }
    return kept;
}

/* ---- Seeding ----------------------------------------------------------- */

/* Loads every seed file. An empty seed set still works: one all-zero seed
 * is added so the loop has something to mutate. */
static void ff_load_seeds(ff_fuzzer_t *fz)
{
    size_t total = 0;
    size_t d;

    for (d = 0; d < fz->opt.seed_dir_count; d++) {
        char **files;
        size_t count;
        size_t i;

        files = ff_list_files(fz->opt.seed_dirs[d], &count);
        if (files == NULL) {
            ff_warn("seed path '%s' cannot be read", fz->opt.seed_dirs[d]);
            continue;
        }
        for (i = 0; i < count; i++) {
            size_t len = 0;
            uint8_t *data = ff_read_file(files[i], fz->opt.max_input, &len);
            if (data == NULL) {
                ff_warn("cannot read seed '%s'", files[i]);
                continue;
            }
            /* Seeds are run even if they add no coverage, so the auto-dict
             * sees their comparisons; only novel ones join the corpus. */
            if (!ff_submit(fz, data, len, FF_NO_PARENT, "seed")) {
                /* Force-keep the very first seed so the corpus is non-empty
                 * even when a seed triggers no instrumentation novelty. */
                if (fz->corpus.count == 0u && total == 0u) {
                    ff_corpus_add(&fz->corpus, data, len, fz->trace, fz->exec.last_exec_ns,
                                  FF_NO_PARENT, ff_elapsed_ms(fz), "seed");
                }
            }
            total++;
            free(data);
        }
        ff_free_list(files, count);
    }
    ff_harvest_tokens(fz);

    if (fz->corpus.count == 0u) {
        uint8_t zero[64] = { 0 };
        ff_warn("no usable seeds; starting from a single empty-ish input");
        ff_submit(fz, zero, sizeof zero, FF_NO_PARENT, "default");
        if (fz->corpus.count == 0u) {
            ff_corpus_add(&fz->corpus, zero, sizeof zero, fz->trace, fz->exec.last_exec_ns,
                          FF_NO_PARENT, 0, "default");
        }
    }
    fz->edges_covered = (uint32_t)ff_cov_count_covered(fz->virgin, fz->exec.map_used);
    if (!fz->opt.quiet) {
        ff_ui_event(true, "loaded %zu seeds -> %zu corpus entries, %u edges%s",
                    total, fz->corpus.count, fz->edges_covered,
                    fz->opt.cmp_tokens ? "" : " (auto-dict off)");
    }
}

/* ---- Timeline + reports ------------------------------------------------ */

static void ff_record_timeline(ff_fuzzer_t *fz)
{
    ff_cov_point_t point;

    point.time_ms = ff_elapsed_ms(fz);
    point.execs = fz->total_execs;
    point.edges = fz->edges_covered;
    point.corpus = (uint32_t)fz->corpus.count;
    point.crashes = (uint32_t)fz->crash_count;
    if (fz->timeline_count == fz->timeline_cap) {
        fz->timeline_cap = fz->timeline_cap != 0u ? fz->timeline_cap * 2u : 256u;
        fz->timeline = ff_xrealloc(fz->timeline, fz->timeline_cap * sizeof *fz->timeline);
    }
    fz->timeline[fz->timeline_count++] = point;
}

/* ---- Budget ------------------------------------------------------------ */

static bool ff_budget_left(const ff_fuzzer_t *fz)
{
    if (ff_interrupted || fz->stop) {
        return false;
    }
    if (fz->opt.max_execs != 0u && fz->total_execs >= fz->opt.max_execs) {
        return false;
    }
    if (fz->opt.max_time_s != 0u && ff_elapsed_ms(fz) >= fz->opt.max_time_s * 1000ull) {
        return false;
    }
    return true;
}

/* ---- Deterministic stage ---------------------------------------------- */

/*
 * Before havoc, each new corpus entry gets one systematic pass of single,
 * reversible edits: walk every bit, add/subtract small amounts to every
 * byte, and drop "interesting" values in. This is AFL's deterministic
 * stage. It matters because havoc, which stacks many random edits, tends
 * to smash small structured inputs - so a one-byte gate like "version == 2"
 * or a header checksum is found far more reliably by trying each byte's
 * values one at a time than by hoping a chaotic havoc round lands exactly
 * that byte and nothing else. Entries above a size cap skip it (the pass is
 * O(len) runs and would be wasteful on large inputs); havoc covers those.
 */
#define FF_DET_MAX_LEN 3072u

static const int8_t ff_det_int8[] = { -128, -1, 0, 1, 16, 32, 64, 100, 127 };
static const int16_t ff_det_int16[] = { -32768, -129, 128, 255, 256, 512, 1000, 1024, 4096, 32767 };

static void ff_deterministic(ff_fuzzer_t *fz, ff_entry_t *entry)
{
    size_t len = entry->len;
    uint8_t *buf = fz->scratch;
    size_t i;
    size_t k;

    entry->det_done = true; /* set first: we run it at most once per entry */
    if (len == 0u || len > FF_DET_MAX_LEN) {
        return;
    }
    memcpy(buf, entry->data, len);

    /* 1. Walking single-bit flips. */
    for (i = 0; i < len * 8u && ff_budget_left(fz); i++) {
        uint8_t mask = (uint8_t)(1u << (i % 8u));
        buf[i / 8u] ^= mask;
        ff_submit(fz, buf, len, entry->id, "det-bitflip");
        buf[i / 8u] ^= mask; /* restore */
    }
    /* 2. 8-bit add/subtract (steps over small counters and length fields). */
    for (i = 0; i < len && ff_budget_left(fz); i++) {
        uint8_t original = buf[i];
        uint8_t delta;
        for (delta = 1; delta <= FF_ARITH_MAX; delta++) {
            buf[i] = (uint8_t)(original + delta);
            ff_submit(fz, buf, len, entry->id, "det-arith");
            buf[i] = (uint8_t)(original - delta);
            ff_submit(fz, buf, len, entry->id, "det-arith");
        }
        buf[i] = original;
    }
    /* 3. 8-bit interesting values. */
    for (i = 0; i < len && ff_budget_left(fz); i++) {
        uint8_t original = buf[i];
        for (k = 0; k < sizeof ff_det_int8 / sizeof ff_det_int8[0]; k++) {
            uint8_t value = (uint8_t)ff_det_int8[k];
            if (value == original) {
                continue;
            }
            buf[i] = value;
            ff_submit(fz, buf, len, entry->id, "det-interesting8");
        }
        buf[i] = original;
    }
    /* 4. 16-bit interesting values, both byte orders. */
    for (i = 0; i + 2u <= len && ff_budget_left(fz); i++) {
        uint8_t saved0 = buf[i];
        uint8_t saved1 = buf[i + 1u];
        for (k = 0; k < sizeof ff_det_int16 / sizeof ff_det_int16[0]; k++) {
            uint16_t value = (uint16_t)ff_det_int16[k];
            buf[i] = (uint8_t)value;             /* little-endian */
            buf[i + 1u] = (uint8_t)(value >> 8);
            ff_submit(fz, buf, len, entry->id, "det-interesting16");
            buf[i] = (uint8_t)(value >> 8);      /* big-endian */
            buf[i + 1u] = (uint8_t)value;
            ff_submit(fz, buf, len, entry->id, "det-interesting16");
        }
        buf[i] = saved0;
        buf[i + 1u] = saved1;
    }
}

/* ---- Setup / teardown -------------------------------------------------- */

static void ff_fuzzer_init(ff_fuzzer_t *fz, const ff_fuzz_options_t *options)
{
    char err[1024];
    ff_exec_config_t exec_config;

    memset(fz, 0, sizeof *fz);
    fz->opt = *options;
    fz->start_ns = ff_now_ns();

    ff_rng_seed(&fz->rng, options->seed);
    ff_dict_init(&fz->user_dict, 0);
    ff_dict_init(&fz->auto_dict, 4096);
    if (options->dict_path != NULL) {
        int added = ff_dict_load_file(&fz->user_dict, options->dict_path, err, sizeof err);
        if (added < 0) {
            ff_die("%s", err);
        }
        if (!options->quiet) {
            ff_ui_event(true, "dictionary: %d tokens from %s", added, options->dict_path);
        }
    }
    ff_mutator_init(&fz->mutator, &fz->rng, &fz->user_dict, &fz->auto_dict);

    exec_config.argv = options->argv;
    exec_config.timeout_ms = options->timeout_ms;
    exec_config.symbolize = false;
    exec_config.cmp_tokens = options->cmp_tokens;
    exec_config.mem_limit_mb = options->mem_limit_mb;
    if (ff_exec_start(&fz->exec, &exec_config, err, sizeof err) != 0) {
        ff_die("%s", err);
    }

    ff_corpus_init(&fz->corpus, fz->exec.map_used, !options->deterministic_cost);
    fz->virgin = ff_xmalloc(fz->exec.map_used);
    memset(fz->virgin, 0xff, fz->exec.map_used);
    fz->trace = ff_xmalloc(fz->exec.map_used);
    fz->scratch = ff_xmalloc(options->max_input);
    ff_mkdir_p(options->out_dir);

    if (!options->quiet) {
        ff_ui_event(true, "target %s: %u edges instrumented (map %zu bytes used)",
                    options->argv[0], fz->exec.guard_count, fz->exec.map_used);
    }
}

static void ff_fuzzer_free(ff_fuzzer_t *fz)
{
    ff_exec_stop(&fz->exec);
    ff_corpus_free(&fz->corpus);
    ff_dict_free(&fz->user_dict);
    ff_dict_free(&fz->auto_dict);
    free(fz->virgin);
    free(fz->trace);
    free(fz->scratch);
    free(fz->crashes);
    free(fz->timeline);
}

/* ---- The loop ---------------------------------------------------------- */

int ff_fuzzer_run(const ff_fuzz_options_t *options)
{
    ff_fuzzer_t fz;
    uint64_t last_housekeep_execs = 0;
    int unique_crashes;

    ff_interrupted = 0;
    ff_install_signals();
    ff_fuzzer_init(&fz, options);
    ff_load_seeds(&fz);
    ff_record_timeline(&fz);
    if (!options->quiet) {
        ff_ui_begin();
    }

    while (ff_budget_left(&fz)) {
        size_t index = ff_corpus_select(&fz.corpus, &fz.rng);
        ff_entry_t *entry = fz.corpus.entries[index];
        size_t len = entry->len;
        const char *origin = "havoc";

        /* A brand-new entry gets the systematic deterministic pass first;
         * only afterwards is it fuzzed with random havoc. */
        if (!entry->det_done) {
            ff_deterministic(&fz, entry);
            goto housekeep;
        }

        if (len > options->max_input) {
            len = options->max_input;
        }
        memcpy(fz.scratch, entry->data, len);

        /* ~15% of the time, splice with another entry before havoc: this
         * is how two independently discovered structures get combined. */
        if (fz.corpus.count > 1u && ff_rng_chance(&fz.rng, 15)) {
            size_t other = (size_t)ff_rng_below(&fz.rng, fz.corpus.count);
            len = ff_mutate_splice(&fz.mutator, fz.scratch, len, options->max_input,
                                   fz.corpus.entries[other]->data, fz.corpus.entries[other]->len);
            origin = "splice";
        }
        len = ff_mutate_havoc(&fz.mutator, fz.scratch, len, options->max_input);
        ff_submit(&fz, fz.scratch, len, entry->id, origin);

    housekeep:
        /* Count by executions, not loop iterations, so one long
         * deterministic pass still yields smooth timeline points. */
        if (fz.total_execs - last_housekeep_execs >= FF_HOUSEKEEP_EXECS) {
            last_housekeep_execs = fz.total_execs;
            fz.cycles = fz.corpus.count != 0u ? fz.total_execs / fz.corpus.count : 0;
            ff_harvest_tokens(&fz);
            ff_corpus_refresh(&fz.corpus);
            ff_record_timeline(&fz);
            if (!options->quiet) {
                ff_ui_status(&fz);
            }
            if (options->json || options->html) {
                ff_fuzzer_write_reports(&fz, false);
            }
        }
    }

    ff_record_timeline(&fz);
    if (!options->quiet) {
        ff_ui_end(&fz);
    }
    ff_fuzzer_write_reports(&fz, true);
    unique_crashes = (int)fz.crash_count;
    ff_fuzzer_free(&fz);
    return unique_crashes;
}
