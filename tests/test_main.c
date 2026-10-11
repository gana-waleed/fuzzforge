/*
 * test_main.c - the unit-test runner.
 *
 *   fuzzforge_tests          run the fast pure-logic tests
 *   fuzzforge_tests --e2e    run the end-to-end tests (need target binaries
 *                            via FF_TINY_TARGET / FF_MAZE_TARGET)
 *
 * The Makefile runs the logic tests first (fast feedback) and then the
 * end-to-end tests separately, so a slow target build never blocks them.
 */
#include <stdio.h>
#include <string.h>

#include "test_harness.h"

int main(int argc, char **argv)
{
    int e2e = (argc > 1 && strcmp(argv[1], "--e2e") == 0);

    if (e2e) {
        ff_run_e2e_tests();
    } else {
        printf("== unit tests ==\n");
        ff_run_logic_tests();
    }

    printf("\n%d checks, %d failure(s)%s\n", ff_test_checks, ff_test_failures,
           ff_test_failures == 0 ? "  -- all passed" : "");
    return ff_test_failures == 0 ? 0 : 1;
}
