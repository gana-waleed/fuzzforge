/*
 * ui.c - terminal status line and event log. See ui.h.
 */
#define _POSIX_C_SOURCE 200809L

#include "ui.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "util.h"

static bool ff_ui_tty;       /* stdout is a terminal */
static bool ff_ui_line_shown; /* a status line is currently on screen */

void ff_ui_format_duration(uint64_t ms, char *out, size_t out_len)
{
    uint64_t seconds = ms / 1000u;

    if (ms < 1000u) {
        snprintf(out, out_len, "%llums", (unsigned long long)ms);
    } else if (seconds < 60u) {
        snprintf(out, out_len, "%.1fs", (double)ms / 1000.0);
    } else if (seconds < 3600u) {
        snprintf(out, out_len, "%llum%02llus", (unsigned long long)(seconds / 60u),
                 (unsigned long long)(seconds % 60u));
    } else {
        snprintf(out, out_len, "%lluh%02llum", (unsigned long long)(seconds / 3600u),
                 (unsigned long long)((seconds % 3600u) / 60u));
    }
}

/* Erase the status line so an event or the summary prints cleanly. */
static void ff_ui_clear_line(void)
{
    if (ff_ui_line_shown) {
        fputs("\r\033[K", stdout);
        ff_ui_line_shown = false;
    }
}

void ff_ui_begin(void)
{
    ff_ui_tty = isatty(STDOUT_FILENO) != 0;
}

void ff_ui_event(bool important, const char *fmt, ...)
{
    va_list args;

    (void)important;
    ff_ui_clear_line();
    fputs("[*] ", stdout);
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
    fputc('\n', stdout);
    fflush(stdout);
}

void ff_ui_status(ff_fuzzer_t *fz)
{
    uint64_t elapsed_ms = (ff_now_ns() - fz->start_ns) / 1000000ull;
    double seconds = (double)elapsed_ms / 1000.0;
    double execs_per_s = seconds > 0.0 ? (double)fz->total_execs / seconds : 0.0;
    char run_time[32];
    char since_path[32];

    if (!ff_ui_tty) {
        return; /* no in-place line on a pipe: ff_ui_event logs milestones */
    }
    ff_ui_format_duration(elapsed_ms, run_time, sizeof run_time);
    ff_ui_format_duration(elapsed_ms - fz->last_new_path_ms, since_path, sizeof since_path);

    printf("\r\033[K[%s] execs=%llu (%.0f/s) edges=%u corpus=%zu crashes=%zu "
           "last-path=%s ago",
           run_time, (unsigned long long)fz->total_execs, execs_per_s, fz->edges_covered,
           fz->corpus.count, fz->crash_count, since_path);
    fflush(stdout);
    ff_ui_line_shown = true;
}

void ff_ui_end(ff_fuzzer_t *fz)
{
    uint64_t elapsed_ms = (ff_now_ns() - fz->start_ns) / 1000000ull;
    double seconds = (double)elapsed_ms / 1000.0;
    char run_time[32];
    size_t i;

    ff_ui_clear_line();
    ff_ui_format_duration(elapsed_ms, run_time, sizeof run_time);
    printf("\n==== FuzzForge summary ====\n");
    printf("  run time        : %s\n", run_time);
    printf("  executions      : %llu (%.0f/s average)\n", (unsigned long long)fz->total_execs,
           seconds > 0.0 ? (double)fz->total_execs / seconds : 0.0);
    printf("  edges covered   : %u of %u instrumented\n", fz->edges_covered,
           fz->exec.guard_count);
    printf("  corpus entries  : %zu (%llu bytes total)\n", fz->corpus.count,
           (unsigned long long)fz->corpus.total_bytes);
    printf("  favored entries : %zu\n", fz->corpus.favored_count);
    printf("  unique crashes  : %zu (%llu total, incl. duplicates)\n", fz->crash_count,
           (unsigned long long)fz->total_crashes);
    printf("  timeouts        : %llu\n", (unsigned long long)fz->exec_timeouts);
    if (fz->opt.cmp_tokens) {
        printf("  auto-dict tokens: %zu\n", fz->auto_dict.count);
    }
    if (fz->exec.restarts != 0u) {
        printf("  forkserver restarts: %llu (a target problem, not a bug)\n",
               (unsigned long long)fz->exec.restarts);
    }
    for (i = 0; i < fz->crash_count; i++) {
        char first_seen[32];
        ff_ui_format_duration(fz->crashes[i].first_found_ms, first_seen, sizeof first_seen);
        printf("    #%zu  %s  [%s]  x%llu  first@%s  -> crashes/%s\n", i + 1,
               fz->crashes[i].summary, fz->crashes[i].status,
               (unsigned long long)fz->crashes[i].count, first_seen, fz->crashes[i].filename);
    }
    if (fz->crash_count == 0u) {
        printf("    no crashes found in this budget\n");
    }
    fflush(stdout);
}
