/*
 * test_harness.h - a tiny zero-dependency unit-test harness.
 *
 * CHECK(cond) records one assertion and prints the file/line on failure.
 * RUN_TEST(fn) runs one test function and prints PASS/FAIL. The totals
 * decide the process exit code (0 only if everything passed).
 */
#ifndef FF_TEST_HARNESS_H
#define FF_TEST_HARNESS_H

#include <stdio.h>
#include <string.h>

extern int ff_test_checks;
extern int ff_test_failures;
extern int ff_test_case_failures;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        ff_test_checks++;                                                              \
        if (!(cond)) {                                                                 \
            ff_test_failures++;                                                        \
            ff_test_case_failures++;                                                   \
            printf("    FAIL %s:%d: CHECK(%s)\n", __FILE__, __LINE__, #cond);          \
        }                                                                              \
    } while (0)

#define CHECK_EQ_U(got, want)                                                          \
    do {                                                                               \
        unsigned long long g_ = (unsigned long long)(got);                             \
        unsigned long long w_ = (unsigned long long)(want);                            \
        ff_test_checks++;                                                              \
        if (g_ != w_) {                                                                \
            ff_test_failures++;                                                        \
            ff_test_case_failures++;                                                   \
            printf("    FAIL %s:%d: %s == %s (got %llu, want %llu)\n", __FILE__,        \
                   __LINE__, #got, #want, g_, w_);                                     \
        }                                                                              \
    } while (0)

#define RUN_TEST(fn)                                                                   \
    do {                                                                               \
        int before = ff_test_case_failures;                                            \
        printf("  %-40s", #fn);                                                        \
        fflush(stdout);                                                                \
        fn();                                                                          \
        printf("%s\n", ff_test_case_failures == before ? " ok" : " <-- FAILED");       \
    } while (0)

/* Like RUN_TEST but for a test function that takes one argument (e.g. a
 * target path). The newline comes first because such tests print notes. */
#define RUN_TEST_ARG(fn, arg)                                                          \
    do {                                                                               \
        int before = ff_test_case_failures;                                            \
        printf("  %s\n", #fn);                                                         \
        fflush(stdout);                                                                \
        fn(arg);                                                                       \
        printf("  %-40s%s\n", #fn, ff_test_case_failures == before ? " ok" : " FAILED");\
    } while (0)

void ff_run_logic_tests(void);  /* pure-logic suites (test_units.c) */
int ff_run_e2e_tests(void);     /* fork-server + maze (test_e2e.c) */

#endif /* FF_TEST_HARNESS_H */
