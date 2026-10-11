/*
 * test_e2e.c - tests that need a real target process:
 *   1. a fork-server round trip against the tiny target (ok / crash /
 *      timeout classification, coverage, and that different inputs take
 *      different paths);
 *   2. the headline end-to-end test: FuzzForge finds the maze.c bug within
 *      a bounded number of executions with a fixed seed.
 *
 * The target binaries are passed in through the environment so the Makefile
 * controls exactly which build is used.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "test_harness.h"

#include "coverage.h"
#include "executor.h"
#include "fuzzer.h"
#include "util.h"

static const char *target_path(const char *env, const char *what)
{
    const char *path = getenv(env);
    if (path == NULL || path[0] == '\0') {
        printf("    (skipped: %s not set; build with the Makefile)\n", what);
    }
    return path;
}

/* ---- Fork-server round trip -------------------------------------------- */

static void test_forkserver_roundtrip(const char *tiny)
{
    char *argv[2];
    ff_exec_config_t config;
    ff_executor_t exec;
    char err[1024];
    uint8_t a_trace[FF_MAP_SIZE];
    uint8_t x_trace[FF_MAP_SIZE];
    size_t used;

    argv[0] = (char *)tiny;
    argv[1] = NULL;
    memset(&config, 0, sizeof config);
    config.argv = argv;
    config.timeout_ms = 1000;
    config.cmp_tokens = false;

    if (ff_exec_start(&exec, &config, err, sizeof err) != 0) {
        printf("    FAIL: cannot start tiny target: %s\n", err);
        ff_test_failures++;
        ff_test_case_failures++;
        return;
    }
    used = exec.map_used;
    CHECK(exec.guard_count > 0); /* the target is instrumented */

    /* A clean input exits OK. */
    CHECK(ff_exec_run(&exec, (const uint8_t *)"x", 1) == FF_RUN_OK);
    memcpy(x_trace, exec.shm->map, used);
    ff_cov_classify(x_trace, used);

    /* An 'A' input takes the extra branch, so it covers an edge "x" did not. */
    CHECK(ff_exec_run(&exec, (const uint8_t *)"A", 1) == FF_RUN_OK);
    memcpy(a_trace, exec.shm->map, used);
    ff_cov_classify(a_trace, used);
    {
        size_t i;
        int extra_edge = 0;
        for (i = 1; i < used; i++) {
            if (a_trace[i] != 0 && x_trace[i] == 0) {
                extra_edge = 1;
            }
        }
        CHECK(extra_edge); /* different inputs really do take different paths */
    }

    /* "BUG" dereferences NULL -> a crash. */
    CHECK(ff_exec_run(&exec, (const uint8_t *)"BUG", 3) == FF_RUN_CRASH);

    /* "HANG" spins forever -> a timeout (the executor kills it). */
    CHECK(ff_exec_run(&exec, (const uint8_t *)"HANG", 4) == FF_RUN_TIMEOUT);

    /* The fork server survived a crash and a timeout and still works. */
    CHECK(ff_exec_run(&exec, (const uint8_t *)"ok", 2) == FF_RUN_OK);
    CHECK_EQ_U(exec.restarts, 0); /* it never had to be restarted */

    ff_exec_stop(&exec);
}

/* ---- Maze end-to-end --------------------------------------------------- */

static void test_maze_is_found(const char *maze)
{
    char tmpl[] = "/tmp/ff_e2e_XXXXXX";
    char *dir = mkdtemp(tmpl);
    char seed_dir[256];
    char out_dir[256];
    char seed_file[300];
    char *seed_dirs[1];
    char *argv[2];
    ff_fuzz_options_t opt;
    uint8_t seed[9] = { 'M', 'A', 'Z', 'E', 2, 0, 0, 0, 0 }; /* magic+ver, bad checksum */
    int crashes;

    if (dir == NULL) {
        printf("    FAIL: cannot make temp dir\n");
        ff_test_failures++;
        ff_test_case_failures++;
        return;
    }
    snprintf(seed_dir, sizeof seed_dir, "%s/seeds", dir);
    snprintf(out_dir, sizeof out_dir, "%s/out", dir);
    ff_mkdir_p(seed_dir);
    snprintf(seed_file, sizeof seed_file, "%s/s", seed_dir);
    ff_write_file(seed_file, seed, sizeof seed);

    seed_dirs[0] = seed_dir;
    argv[0] = (char *)maze;
    argv[1] = NULL;

    memset(&opt, 0, sizeof opt);
    opt.argv = argv;
    opt.out_dir = out_dir;
    opt.seed_dirs = seed_dirs;
    opt.seed_dir_count = 1;
    opt.seed = 1;
    /* Bounded so a regression cannot hang CI; comfortably more than the
     * ~20k executions the climb needs with this seed. */
    opt.max_execs = 1500000;
    opt.max_time_s = 120;
    opt.timeout_ms = 1000;
    opt.max_input = 4096;
    opt.cmp_tokens = true;
    opt.quiet = true;

    crashes = ff_fuzzer_run(&opt);
    printf("    (maze: %d unique crash(es) found)\n", crashes);
    CHECK(crashes >= 1); /* the whole point: FuzzForge reaches the bug */
}

int ff_run_e2e_tests(void)
{
    const char *tiny = target_path("FF_TINY_TARGET", "tiny target");
    const char *maze = target_path("FF_MAZE_TARGET", "maze target");

    printf("== end-to-end tests ==\n");
    if (tiny != NULL) {
        RUN_TEST_ARG(test_forkserver_roundtrip, tiny);
    }
    if (maze != NULL) {
        RUN_TEST_ARG(test_maze_is_found, maze);
    }
    return ff_test_case_failures;
}
