/*
 * main.c - the fuzzforge command-line tool.
 *
 *   fuzzforge fuzz     -i SEEDS -o OUT [options] -- TARGET [args...]
 *   fuzzforge baseline -i SEEDS -o OUT [options] -- TARGET [args...]
 *   fuzzforge cmin     -i CORPUS -o OUTDIR       -- TARGET [args...]
 *   fuzzforge tmin     -i CRASH  -o OUTFILE      -- TARGET [args...]
 *
 * Everything after "--" is the target command line. The target must be
 * built with the FuzzForge runtime (ff_rt.o) and coverage instrumentation;
 * see the Makefile's ff-cc / harnesses targets.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "baseline.h"
#include "fuzzer.h"
#include "minimize.h"
#include "util.h"

#define FF_DEFAULT_TIMEOUT_MS 1000u
#define FF_DEFAULT_MAX_INPUT  (64u * 1024u)

static void ff_usage(FILE *out)
{
    fputs(
        "FuzzForge - a coverage-guided fuzzer, by Gana Waleed\n"
        "\n"
        "usage:\n"
        "  fuzzforge fuzz     -i SEEDS -o OUT [options] -- TARGET [args]\n"
        "  fuzzforge baseline -i SEEDS -o OUT [options] -- TARGET [args]\n"
        "  fuzzforge cmin     -i CORPUS -o OUTDIR [options] -- TARGET [args]\n"
        "  fuzzforge tmin     -i CRASH  -o OUTFILE [options] -- TARGET [args]\n"
        "\n"
        "common options:\n"
        "  -i PATH        seed/corpus directory (repeatable for fuzz/baseline)\n"
        "  -o PATH        output directory (fuzz/baseline/cmin) or file (tmin)\n"
        "  -dict FILE     token dictionary (AFL/libFuzzer format)\n"
        "  -seed N        PRNG seed for a reproducible run (default 0)\n"
        "  -max-time S    stop after S seconds (0 = no limit)\n"
        "  -max-execs N   stop after N executions (0 = no limit)\n"
        "  -timeout MS    per-input time limit in ms (default 1000)\n"
        "  -max-input N   largest test case in bytes (default 65536)\n"
        "  -rss-mb N      sanitizer allocation limit in MB (0 = none)\n"
        "  -no-cmp        disable the comparison-based auto-dictionary\n"
        "  -deterministic schedule ignores exec time (reproducible across machines)\n"
        "  -json          write OUT/stats.json\n"
        "  -html          write OUT/report.html\n"
        "  -quiet         no live status line (for CI and tests)\n"
        "  -h, --help     this message\n"
        "\n"
        "The TARGET (after --) must be built with the FuzzForge runtime; see the\n"
        "Makefile. To reproduce a crash, run the target binary directly on the file:\n"
        "  ./build/target_ff crashes/crash-....\n",
        out);
}

typedef enum { CMD_FUZZ, CMD_BASELINE, CMD_CMIN, CMD_TMIN } ff_command_t;

/* All command-line settings, before they are split into the per-command
 * option structs. */
typedef struct {
    char **seed_dirs;
    size_t seed_dir_count;
    size_t seed_dir_cap;
    char *out;
    char *dict;
    uint64_t seed;
    uint64_t max_time_s;
    uint64_t max_execs;
    unsigned timeout_ms;
    unsigned mem_limit_mb;
    size_t max_input;
    bool cmp_tokens;
    bool deterministic;
    bool json;
    bool html;
    bool quiet;
    char **target_argv;
} ff_args_t;

static void ff_add_seed_dir(ff_args_t *a, char *path)
{
    if (a->seed_dir_count == a->seed_dir_cap) {
        a->seed_dir_cap = a->seed_dir_cap != 0u ? a->seed_dir_cap * 2u : 8u;
        a->seed_dirs = ff_xrealloc(a->seed_dirs, a->seed_dir_cap * sizeof *a->seed_dirs);
    }
    a->seed_dirs[a->seed_dir_count++] = path;
}

/* Returns the argument to a flag, from "-flag value" or "-flag=value". */
static char *ff_flag_value(int argc, char **argv, int *i, const char *equals)
{
    if (equals != NULL) {
        return (char *)equals + 1;
    }
    if (*i + 1 >= argc) {
        ff_die("option '%s' needs a value", argv[*i]);
    }
    (*i)++;
    return argv[*i];
}

static uint64_t ff_parse_u64(const char *text, const char *what)
{
    char *end;
    unsigned long long value;

    value = strtoull(text, &end, 10);
    if (*text == '\0' || *end != '\0') {
        ff_die("invalid number '%s' for %s", text, what);
    }
    return value;
}

int main(int argc, char **argv)
{
    ff_command_t command;
    ff_args_t a;
    int i;

    if (argc < 2 || strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0) {
        ff_usage(argc < 2 ? stderr : stdout);
        return argc < 2 ? 2 : 0;
    }
    if (strcmp(argv[1], "fuzz") == 0) {
        command = CMD_FUZZ;
    } else if (strcmp(argv[1], "baseline") == 0) {
        command = CMD_BASELINE;
    } else if (strcmp(argv[1], "cmin") == 0) {
        command = CMD_CMIN;
    } else if (strcmp(argv[1], "tmin") == 0) {
        command = CMD_TMIN;
    } else {
        ff_die("unknown command '%s' (try --help)", argv[1]);
        return 2;
    }

    memset(&a, 0, sizeof a);
    a.timeout_ms = FF_DEFAULT_TIMEOUT_MS;
    a.max_input = FF_DEFAULT_MAX_INPUT;
    a.cmp_tokens = true;

    for (i = 2; i < argc; i++) {
        char *arg = argv[i];
        char *equals = strchr(arg, '=');
        /* Only treat '=' as a splitter for long-ish flags, not for a path. */
        if (equals != NULL && arg[0] != '-') {
            equals = NULL;
        }

        if (strcmp(arg, "--") == 0) {
            a.target_argv = &argv[i + 1];
            break;
        } else if (strncmp(arg, "-i", 2) == 0 && (arg[2] == '\0' || arg[2] == '=')) {
            ff_add_seed_dir(&a, ff_flag_value(argc, argv, &i, arg[2] == '=' ? arg + 2 : NULL));
        } else if (strncmp(arg, "-o", 2) == 0 && (arg[2] == '\0' || arg[2] == '=')) {
            a.out = ff_flag_value(argc, argv, &i, arg[2] == '=' ? arg + 2 : NULL);
        } else if (strncmp(arg, "-dict", 5) == 0 && (arg[5] == '\0' || arg[5] == '=')) {
            a.dict = ff_flag_value(argc, argv, &i, arg[5] == '=' ? arg + 5 : NULL);
        } else if (strncmp(arg, "-seed", 5) == 0 && (arg[5] == '\0' || arg[5] == '=')) {
            a.seed = ff_parse_u64(ff_flag_value(argc, argv, &i, arg[5] == '=' ? arg + 5 : NULL), "-seed");
        } else if (strncmp(arg, "-max-time", 9) == 0 && (arg[9] == '\0' || arg[9] == '=')) {
            a.max_time_s = ff_parse_u64(ff_flag_value(argc, argv, &i, arg[9] == '=' ? arg + 9 : NULL), "-max-time");
        } else if (strncmp(arg, "-max-execs", 10) == 0 && (arg[10] == '\0' || arg[10] == '=')) {
            a.max_execs = ff_parse_u64(ff_flag_value(argc, argv, &i, arg[10] == '=' ? arg + 10 : NULL), "-max-execs");
        } else if (strncmp(arg, "-timeout", 8) == 0 && (arg[8] == '\0' || arg[8] == '=')) {
            a.timeout_ms = (unsigned)ff_parse_u64(ff_flag_value(argc, argv, &i, arg[8] == '=' ? arg + 8 : NULL), "-timeout");
        } else if (strncmp(arg, "-max-input", 10) == 0 && (arg[10] == '\0' || arg[10] == '=')) {
            a.max_input = (size_t)ff_parse_u64(ff_flag_value(argc, argv, &i, arg[10] == '=' ? arg + 10 : NULL), "-max-input");
        } else if (strncmp(arg, "-rss-mb", 7) == 0 && (arg[7] == '\0' || arg[7] == '=')) {
            a.mem_limit_mb = (unsigned)ff_parse_u64(ff_flag_value(argc, argv, &i, arg[7] == '=' ? arg + 7 : NULL), "-rss-mb");
        } else if (strcmp(arg, "-no-cmp") == 0) {
            a.cmp_tokens = false;
        } else if (strcmp(arg, "-deterministic") == 0) {
            a.deterministic = true;
        } else if (strcmp(arg, "-json") == 0) {
            a.json = true;
        } else if (strcmp(arg, "-html") == 0) {
            a.html = true;
        } else if (strcmp(arg, "-quiet") == 0) {
            a.quiet = true;
        } else {
            ff_die("unknown option '%s' (try --help)", arg);
        }
    }

    if (a.target_argv == NULL || a.target_argv[0] == NULL) {
        ff_die("no target given; put it after '--'");
    }
    if (a.out == NULL) {
        ff_die("no output path; use -o");
    }
    if (a.max_input == 0u || a.max_input > FF_MAX_INPUT) {
        ff_die("-max-input must be between 1 and %u", FF_MAX_INPUT);
    }
    if ((command == CMD_FUZZ || command == CMD_BASELINE) && a.seed_dir_count == 0u) {
        ff_die("no seeds; use -i (an empty directory is fine to start cold)");
    }
    if ((command == CMD_CMIN || command == CMD_TMIN) && a.seed_dir_count != 1u) {
        ff_die("%s needs exactly one -i input", command == CMD_CMIN ? "cmin" : "tmin");
    }

    if (command == CMD_FUZZ) {
        ff_fuzz_options_t options;
        memset(&options, 0, sizeof options);
        options.argv = a.target_argv;
        options.out_dir = a.out;
        options.seed_dirs = a.seed_dirs;
        options.seed_dir_count = a.seed_dir_count;
        options.dict_path = a.dict;
        options.seed = a.seed;
        options.max_execs = a.max_execs;
        options.max_time_s = a.max_time_s;
        options.timeout_ms = a.timeout_ms;
        options.mem_limit_mb = a.mem_limit_mb;
        options.cmp_tokens = a.cmp_tokens;
        options.quiet = a.quiet;
        options.json = a.json;
        options.html = a.html;
        options.max_input = a.max_input;
        options.deterministic_cost = a.deterministic;
        return ff_fuzzer_run(&options) > 0 ? 1 : 0;
    }
    if (command == CMD_BASELINE) {
        ff_baseline_options_t options;
        memset(&options, 0, sizeof options);
        options.argv = a.target_argv;
        options.out_dir = a.out;
        options.seed_dirs = a.seed_dirs;
        options.seed_dir_count = a.seed_dir_count;
        options.dict_path = a.dict;
        options.seed = a.seed;
        options.max_execs = a.max_execs;
        options.max_time_s = a.max_time_s;
        options.timeout_ms = a.timeout_ms;
        options.mem_limit_mb = a.mem_limit_mb;
        options.max_input = a.max_input;
        options.quiet = a.quiet;
        options.json = a.json;
        return ff_baseline_run(&options) > 0 ? 1 : 0;
    }
    {
        ff_min_options_t options;
        memset(&options, 0, sizeof options);
        options.argv = a.target_argv;
        options.input = a.seed_dirs[0];
        options.output = a.out;
        options.timeout_ms = a.timeout_ms;
        options.mem_limit_mb = a.mem_limit_mb;
        options.max_input = a.max_input;
        options.quiet = a.quiet;
        return command == CMD_CMIN ? ff_cmin_run(&options) : ff_tmin_run(&options);
    }
}
