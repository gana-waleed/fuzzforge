/*
 * baseline.c - the dumb random fuzzer, for an honest comparison.
 *
 * It shares FuzzForge's executor, mutation engine and crash triage, but
 * throws away the one thing that makes a fuzzer "smart": coverage feedback.
 * It mutates the seeds with the same havoc, runs them, and keeps NOTHING -
 * no corpus, no notion of "this input made progress". So it can never build
 * a valid header one step at a time; each attempt starts again from a seed.
 *
 * This is the fair control. If FuzzForge finds a bug the baseline does not
 * in the same budget, the difference is exactly the value of coverage
 * guidance - not a faster executor or better mutators, which are identical.
 */
#define _POSIX_C_SOURCE 200809L

#include "baseline.h"

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "dict.h"
#include "executor.h"
#include "mutate.h"
#include "rng.h"
#include "triage.h"
#include "util.h"

static volatile sig_atomic_t ff_base_interrupted;

static void ff_base_on_signal(int sig)
{
    (void)sig;
    ff_base_interrupted = 1;
}

/* A loaded seed. */
typedef struct {
    uint8_t *data;
    size_t len;
} ff_base_seed_t;

/* One distinct crash. */
typedef struct {
    uint64_t hash;
    char summary[256];
    uint64_t count;
    uint64_t first_ms;
} ff_base_bucket_t;

static ff_base_bucket_t *ff_base_find(ff_base_bucket_t *buckets, size_t count, uint64_t hash)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (buckets[i].hash == hash) {
            return &buckets[i];
        }
    }
    return NULL;
}

int ff_baseline_run(const ff_baseline_options_t *options)
{
    ff_exec_config_t exec_config;
    ff_executor_t exec;
    ff_rng_t rng;
    ff_mutator_t mutator;
    ff_dict_t user_dict;
    ff_dict_t empty_auto;
    char err[1024];
    ff_base_seed_t *seeds = NULL;
    size_t seed_count = 0;
    size_t seed_cap = 0;
    uint8_t *scratch;
    ff_base_bucket_t *buckets = NULL;
    size_t bucket_count = 0;
    size_t bucket_cap = 0;
    uint64_t execs = 0;
    uint64_t total_crashes = 0;
    uint64_t start_ns;
    size_t d;
    size_t i;

    signal(SIGINT, ff_base_on_signal);
    signal(SIGTERM, ff_base_on_signal);

    exec_config.argv = options->argv;
    exec_config.timeout_ms = options->timeout_ms;
    exec_config.symbolize = false;
    exec_config.cmp_tokens = false; /* no auto-dictionary: that is feedback */
    exec_config.mem_limit_mb = options->mem_limit_mb;
    if (ff_exec_start(&exec, &exec_config, err, sizeof err) != 0) {
        ff_die("%s", err);
    }

    ff_rng_seed(&rng, options->seed);
    ff_dict_init(&user_dict, 0);
    ff_dict_init(&empty_auto, 0);
    /* The baseline is allowed the user dictionary (it is input, not
     * feedback), so the only difference from FuzzForge stays the corpus. */
    if (options->dict_path != NULL) {
        ff_dict_load_file(&user_dict, options->dict_path, err, sizeof err);
    }
    ff_mutator_init(&mutator, &rng, &user_dict, &empty_auto);
    scratch = ff_xmalloc(options->max_input);
    ff_mkdir_p(options->out_dir);

    for (d = 0; d < options->seed_dir_count; d++) {
        char **files;
        size_t count;
        files = ff_list_files(options->seed_dirs[d], &count);
        if (files == NULL) {
            continue;
        }
        for (i = 0; i < count; i++) {
            size_t len = 0;
            uint8_t *data = ff_read_file(files[i], options->max_input, &len);
            if (data == NULL) {
                continue;
            }
            if (seed_count == seed_cap) {
                seed_cap = seed_cap != 0u ? seed_cap * 2u : 64u;
                seeds = ff_xrealloc(seeds, seed_cap * sizeof *seeds);
            }
            seeds[seed_count].data = data;
            seeds[seed_count].len = len;
            seed_count++;
        }
        ff_free_list(files, count);
    }
    if (seed_count == 0u) {
        /* Match FuzzForge's fallback so the comparison starts level. */
        seeds = ff_xmalloc(sizeof *seeds);
        seeds[0].data = ff_xcalloc(64, 1);
        seeds[0].len = 64;
        seed_count = 1;
    }

    start_ns = ff_now_ns();
    for (;;) {
        uint64_t elapsed_ms = (ff_now_ns() - start_ns) / 1000000ull;
        const ff_base_seed_t *seed;
        size_t len;
        ff_run_result_t result;

        if (ff_base_interrupted) {
            break;
        }
        if (options->max_execs != 0u && execs >= options->max_execs) {
            break;
        }
        if (options->max_time_s != 0u && elapsed_ms >= options->max_time_s * 1000ull) {
            break;
        }

        seed = &seeds[ff_rng_below(&rng, seed_count)];
        len = seed->len < options->max_input ? seed->len : options->max_input;
        memcpy(scratch, seed->data, len);
        len = ff_mutate_havoc(&mutator, scratch, len, options->max_input);
        result = ff_exec_run(&exec, scratch, len);
        execs++;
        if (result != FF_RUN_CRASH && result != FF_RUN_TIMEOUT) {
            continue;
        }

        total_crashes++;
        {
            char report[65536];
            ff_crash_info_t info;
            uint64_t hash;
            ff_base_bucket_t *bucket;

            if (result == FF_RUN_TIMEOUT) {
                hash = 0x7144454144u;
                memset(&info, 0, sizeof info);
            } else {
                ff_exec_read_stderr(&exec, report, sizeof report);
                ff_triage_parse(report, &info);
                hash = ff_triage_hash(&info);
            }
            bucket = ff_base_find(buckets, bucket_count, hash);
            if (bucket != NULL) {
                bucket->count++;
                continue;
            }
            if (bucket_count == bucket_cap) {
                bucket_cap = bucket_cap != 0u ? bucket_cap * 2u : 16u;
                buckets = ff_xrealloc(buckets, bucket_cap * sizeof *buckets);
            }
            bucket = &buckets[bucket_count++];
            bucket->hash = hash;
            bucket->count = 1;
            bucket->first_ms = elapsed_ms;
            if (result == FF_RUN_TIMEOUT) {
                snprintf(bucket->summary, sizeof bucket->summary, "timeout (>= %u ms)",
                         options->timeout_ms);
            } else {
                ff_triage_summary(&info, bucket->summary, sizeof bucket->summary);
            }
            {
                char dir[4096];
                char path[4200];
                snprintf(dir, sizeof dir, "%s/crashes", options->out_dir);
                ff_mkdir_p(dir);
                snprintf(path, sizeof path, "%s/baseline-%016llx", dir,
                         (unsigned long long)hash);
                ff_write_file(path, scratch, len);
            }
            if (!options->quiet) {
                printf("[baseline] CRASH #%zu: %s  (at %llu ms)\n", bucket_count,
                       bucket->summary, (unsigned long long)elapsed_ms);
                fflush(stdout);
            }
        }
    }

    {
        double seconds = (double)(ff_now_ns() - start_ns) / 1e9;
        uint64_t elapsed_ms = (uint64_t)(seconds * 1000.0);
        if (!options->quiet) {
            printf("==== dumb baseline summary ====\n");
            printf("  executions     : %llu (%.0f/s)\n", (unsigned long long)execs,
                   seconds > 0.0 ? (double)execs / seconds : 0.0);
            printf("  unique crashes : %zu (%llu total)\n", bucket_count,
                   (unsigned long long)total_crashes);
            for (i = 0; i < bucket_count; i++) {
                printf("    #%zu  %s  x%llu  first@%llums\n", i + 1, buckets[i].summary,
                       (unsigned long long)buckets[i].count,
                       (unsigned long long)buckets[i].first_ms);
            }
            if (bucket_count == 0u) {
                printf("    no crashes found in this budget\n");
            }
        }
        if (options->json) {
            ff_sbuf_t sb;
            char path[4096];
            ff_sb_init(&sb);
            ff_sb_puts(&sb, "{\n  \"tool\": \"baseline\",\n");
            ff_sb_printf(&sb, "  \"seed\": %llu,\n", (unsigned long long)options->seed);
            ff_sb_printf(&sb, "  \"elapsed_ms\": %llu,\n", (unsigned long long)elapsed_ms);
            ff_sb_printf(&sb, "  \"execs\": %llu,\n", (unsigned long long)execs);
            ff_sb_printf(&sb, "  \"execs_per_sec\": %.1f,\n",
                         seconds > 0.0 ? (double)execs / seconds : 0.0);
            ff_sb_printf(&sb, "  \"unique_crashes\": %zu,\n", bucket_count);
            ff_sb_printf(&sb, "  \"total_crashes\": %llu,\n", (unsigned long long)total_crashes);
            ff_sb_puts(&sb, "  \"crashes\": [");
            for (i = 0; i < bucket_count; i++) {
                ff_sb_puts(&sb, i == 0u ? "\n" : ",\n");
                ff_sb_puts(&sb, "    {\"summary\": ");
                ff_sb_json_string(&sb, buckets[i].summary);
                ff_sb_printf(&sb, ", \"count\": %llu, \"first_found_ms\": %llu}",
                             (unsigned long long)buckets[i].count,
                             (unsigned long long)buckets[i].first_ms);
            }
            ff_sb_puts(&sb, bucket_count != 0u ? "\n  ]\n}\n" : "]\n}\n");
            snprintf(path, sizeof path, "%s/stats.json", options->out_dir);
            ff_write_file(path, sb.data, sb.len);
            ff_sb_free(&sb);
        }
    }

    for (i = 0; i < seed_count; i++) {
        free(seeds[i].data);
    }
    free(seeds);
    free(scratch);
    free(buckets);
    ff_dict_free(&user_dict);
    ff_dict_free(&empty_auto);
    ff_exec_stop(&exec);
    return (int)bucket_count;
}
