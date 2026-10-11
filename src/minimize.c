/*
 * minimize.c - cmin and tmin. See minimize.h.
 */
#define _POSIX_C_SOURCE 200809L

#include "minimize.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "coverage.h"
#include "executor.h"
#include "triage.h"
#include "util.h"

static void ff_min_exec_config(const ff_min_options_t *options, ff_exec_config_t *config)
{
    config->argv = options->argv;
    config->timeout_ms = options->timeout_ms;
    config->symbolize = false;
    config->cmp_tokens = false;
    config->mem_limit_mb = options->mem_limit_mb;
}

/* ---- cmin -------------------------------------------------------------- */

/* One corpus file plus its edge list. */
typedef struct {
    char *path;
    uint8_t *data;
    size_t len;
    uint32_t *edges;
    size_t edge_count;
} ff_cmin_item_t;

static int ff_cmin_compare(const void *a, const void *b)
{
    const ff_cmin_item_t *ia = a;
    const ff_cmin_item_t *ib = b;

    /* Smaller first; ties broken by name so the result is deterministic. */
    if (ia->len != ib->len) {
        return ia->len < ib->len ? -1 : 1;
    }
    return strcmp(ia->path, ib->path);
}

int ff_cmin_run(const ff_min_options_t *options)
{
    ff_exec_config_t exec_config;
    ff_executor_t exec;
    char err[1024];
    char **files;
    size_t file_count;
    ff_cmin_item_t *items;
    size_t item_count = 0;
    uint8_t *trace;
    uint8_t *covered;
    size_t kept = 0;
    size_t total_edges = 0;
    size_t i;
    size_t j;

    ff_min_exec_config(options, &exec_config);
    if (ff_exec_start(&exec, &exec_config, err, sizeof err) != 0) {
        ff_die("%s", err);
    }
    files = ff_list_files(options->input, &file_count);
    if (files == NULL || file_count == 0u) {
        ff_exec_stop(&exec);
        ff_die("cmin: no files in '%s'", options->input);
    }
    trace = ff_xmalloc(exec.map_used);
    covered = ff_xcalloc(exec.map_used, 1);
    items = ff_xcalloc(file_count, sizeof *items);

    /* Run each file once and record its covered edges. */
    for (i = 0; i < file_count; i++) {
        size_t len = 0;
        uint8_t *data = ff_read_file(files[i], options->max_input, &len);
        ff_run_result_t result;

        if (data == NULL) {
            continue;
        }
        result = ff_exec_run(&exec, data, len);
        if (result == FF_RUN_ERROR) {
            free(data);
            continue;
        }
        memcpy(trace, exec.shm->map, exec.map_used);
        ff_cov_classify(trace, exec.map_used);

        items[item_count].path = ff_xstrdup(files[i]);
        items[item_count].data = data;
        items[item_count].len = len;
        items[item_count].edges = ff_xmalloc(exec.map_used * sizeof(uint32_t));
        for (j = 1; j < exec.map_used; j++) {
            if (trace[j] != 0u) {
                items[item_count].edges[items[item_count].edge_count++] = (uint32_t)j;
            }
        }
        item_count++;
    }

    /* Greedy cover: take the smallest file that still adds an edge. Sorting
     * by size first means the kept set favours small, fast inputs. */
    qsort(items, item_count, sizeof *items, ff_cmin_compare);
    ff_mkdir_p(options->output);
    for (i = 0; i < item_count; i++) {
        bool useful = false;
        for (j = 0; j < items[i].edge_count; j++) {
            if (!covered[items[i].edges[j]]) {
                useful = true;
                covered[items[i].edges[j]] = 1;
            }
        }
        if (useful) {
            char out[4160];
            const char *base = strrchr(items[i].path, '/');
            snprintf(out, sizeof out, "%s/%s", options->output, base != NULL ? base + 1 : items[i].path);
            ff_write_file(out, items[i].data, items[i].len);
            kept++;
        }
    }
    total_edges = ff_cov_count_nonzero(covered, exec.map_used);

    if (!options->quiet) {
        printf("cmin: %zu files -> %zu kept, covering %zu edges\n", item_count, kept, total_edges);
    }
    for (i = 0; i < item_count; i++) {
        free(items[i].path);
        free(items[i].data);
        free(items[i].edges);
    }
    free(items);
    free(trace);
    free(covered);
    ff_free_list(files, file_count);
    ff_exec_stop(&exec);
    return kept != 0u ? 0 : 1;
}

/* ---- tmin -------------------------------------------------------------- */

/* The crash signature of running data once; 0 if it did not crash. */
static uint64_t ff_crash_signature(ff_executor_t *exec, const uint8_t *data, size_t len)
{
    ff_run_result_t result = ff_exec_run(exec, data, len);
    char report[65536];
    ff_crash_info_t info;

    if (result == FF_RUN_TIMEOUT) {
        return 0x7144454144u; /* same sentinel the fuzzer uses for timeouts */
    }
    if (result != FF_RUN_CRASH) {
        return 0;
    }
    ff_exec_read_stderr(exec, report, sizeof report);
    ff_triage_parse(report, &info);
    return ff_triage_hash(&info);
}

int ff_tmin_run(const ff_min_options_t *options)
{
    ff_exec_config_t exec_config;
    ff_executor_t exec;
    char err[1024];
    uint8_t *data;
    size_t len = 0;
    uint64_t target_sig;
    uint8_t *work;
    bool changed = true;
    size_t rounds = 0;

    ff_min_exec_config(options, &exec_config);
    if (ff_exec_start(&exec, &exec_config, err, sizeof err) != 0) {
        ff_die("%s", err);
    }
    data = ff_read_file(options->input, options->max_input, &len);
    if (data == NULL) {
        ff_exec_stop(&exec);
        ff_die("tmin: cannot read '%s'", options->input);
    }
    target_sig = ff_crash_signature(&exec, data, len);
    if (target_sig == 0u) {
        ff_warn("tmin: '%s' does not crash the target; nothing to minimise", options->input);
        free(data);
        ff_exec_stop(&exec);
        return 1;
    }
    work = ff_xmalloc(options->max_input != 0u ? options->max_input : 1u);

    /*
     * Two passes repeated until nothing changes:
     *  1. block deletion at shrinking chunk sizes (ddmin-style): try to cut
     *     out big pieces first, then smaller ones;
     *  2. byte normalisation: set each remaining byte to '0' then 0, which
     *     makes the reproducer readable and exposes "don't care" bytes.
     * Every candidate must reproduce the ORIGINAL crash signature.
     */
    while (changed) {
        size_t chunk;
        size_t pos;

        changed = false;
        for (chunk = len / 2u; chunk > 0u; chunk /= 2u) {
            pos = 0;
            while (pos < len) {
                size_t cut = chunk < len - pos ? chunk : len - pos;
                size_t tail = len - pos - cut;

                if (len - cut == 0u) {
                    pos += cut;
                    continue; /* never try the empty input */
                }
                memcpy(work, data, pos);
                memcpy(work + pos, data + pos + cut, tail);
                if (ff_crash_signature(&exec, work, len - cut) == target_sig) {
                    memcpy(data, work, len - cut);
                    len -= cut;
                    changed = true;
                    /* keep pos: the next chunk slid into this position */
                } else {
                    pos += cut;
                }
            }
        }
        /* Byte normalisation. */
        {
            size_t i;
            for (i = 0; i < len; i++) {
                uint8_t original = data[i];
                if (original == '0') {
                    continue;
                }
                data[i] = '0';
                if (ff_crash_signature(&exec, data, len) != target_sig) {
                    data[i] = original;
                } else {
                    changed = true;
                }
            }
        }
        rounds++;
    }

    if (ff_write_file(options->output, data, len) != 0) {
        ff_die("tmin: cannot write '%s'", options->output);
    }
    if (!options->quiet) {
        printf("tmin: minimised to %zu bytes in %zu rounds (crash preserved) -> %s\n", len,
               rounds, options->output);
    }
    free(data);
    free(work);
    ff_exec_stop(&exec);
    return 0;
}
