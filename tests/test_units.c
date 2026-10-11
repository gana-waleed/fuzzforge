/*
 * test_units.c - unit tests for the pure-logic parts of the fuzzer:
 * the RNG, mutators, bucketing, coverage novelty, corpus, dictionary, and
 * the sanitizer-report parser / crash hashing.
 *
 * These need no target process, so they are fast and run everywhere.
 */
#include <stdlib.h>
#include <string.h>

#include "test_harness.h"

#include "corpus.h"
#include "coverage.h"
#include "dict.h"
#include "mutate.h"
#include "rng.h"
#include "triage.h"

int ff_test_checks;
int ff_test_failures;
int ff_test_case_failures;

/* ---- RNG --------------------------------------------------------------- */

static void test_rng_is_deterministic(void)
{
    ff_rng_t a;
    ff_rng_t b;
    int i;

    ff_rng_seed(&a, 12345);
    ff_rng_seed(&b, 12345);
    for (i = 0; i < 1000; i++) {
        CHECK(ff_rng_next(&a) == ff_rng_next(&b));
    }
    /* A different seed gives a different stream. */
    ff_rng_seed(&a, 1);
    ff_rng_seed(&b, 2);
    CHECK(ff_rng_next(&a) != ff_rng_next(&b));
}

static void test_rng_below_is_in_range(void)
{
    ff_rng_t rng;
    int i;
    int seen_zero = 0;
    int seen_top = 0;

    ff_rng_seed(&rng, 7);
    for (i = 0; i < 100000; i++) {
        uint64_t v = ff_rng_below(&rng, 10);
        CHECK(v < 10);
        seen_zero |= (v == 0);
        seen_top |= (v == 9);
    }
    CHECK(seen_zero && seen_top);          /* both ends occur */
    CHECK(ff_rng_below(&rng, 1) == 0);     /* limit 1 is always 0 */
}

/* ---- Bucketing --------------------------------------------------------- */

static void test_bucketing(void)
{
    CHECK_EQ_U(ff_cov_bucket(0), 0);
    CHECK_EQ_U(ff_cov_bucket(1), 1);
    CHECK_EQ_U(ff_cov_bucket(2), 2);
    CHECK_EQ_U(ff_cov_bucket(3), 4);
    CHECK_EQ_U(ff_cov_bucket(4), 8);
    CHECK_EQ_U(ff_cov_bucket(7), 8);
    CHECK_EQ_U(ff_cov_bucket(8), 16);
    CHECK_EQ_U(ff_cov_bucket(15), 16);
    CHECK_EQ_U(ff_cov_bucket(16), 32);
    CHECK_EQ_U(ff_cov_bucket(31), 32);
    CHECK_EQ_U(ff_cov_bucket(32), 64);
    CHECK_EQ_U(ff_cov_bucket(127), 64);
    CHECK_EQ_U(ff_cov_bucket(128), 128);
    CHECK_EQ_U(ff_cov_bucket(255), 128);
    /* Every bucket is a single bit (so novelty is a clean OR). */
    unsigned c;
    for (c = 0; c < 256u; c++) {
        uint8_t b = ff_cov_bucket((uint8_t)c);
        CHECK((b & (uint8_t)(b - 1u)) == 0); /* power of two or zero */
    }
}

static void test_classify_in_place(void)
{
    uint8_t map[16] = { 0 };
    map[1] = 1;
    map[2] = 5;    /* -> bucket 8 */
    map[3] = 200;  /* -> bucket 128 */
    ff_cov_classify(map, sizeof map);
    CHECK_EQ_U(map[1], 1);
    CHECK_EQ_U(map[2], 8);
    CHECK_EQ_U(map[3], 128);
    CHECK_EQ_U(map[0], 0);
}

/* ---- Coverage novelty -------------------------------------------------- */

static void test_novelty_detection(void)
{
    enum { N = 16 };
    uint8_t virgin[N];
    uint8_t trace[N];

    memset(virgin, 0xff, sizeof virgin);
    memset(trace, 0, sizeof trace);

    /* First time an edge is hit: a brand-new edge. */
    trace[3] = 1;
    CHECK(ff_cov_update_virgin(virgin, trace, N) == FF_NOVEL_EDGE);
    /* Same trace again: nothing new. */
    CHECK(ff_cov_update_virgin(virgin, trace, N) == FF_NOVEL_NONE);
    /* Same edge, a higher hit bucket: a new bucket, not a new edge. */
    trace[3] = 8;
    CHECK(ff_cov_update_virgin(virgin, trace, N) == FF_NOVEL_BUCKET);
    /* And now that bucket is known too. */
    CHECK(ff_cov_update_virgin(virgin, trace, N) == FF_NOVEL_NONE);
    /* check (non-mutating) agrees and does not change virgin. */
    trace[4] = 1;
    CHECK(ff_cov_check_virgin(virgin, trace, N) == FF_NOVEL_EDGE);
    CHECK(ff_cov_check_virgin(virgin, trace, N) == FF_NOVEL_EDGE); /* still novel */
    CHECK_EQ_U(ff_cov_count_covered(virgin, N), 1);               /* only edge 3 */
}

/* ---- Mutators ---------------------------------------------------------- */

/* Run every operator, and havoc, many times against a buffer with guard
 * bytes just past the capacity. Assert the returned length never exceeds
 * the capacity and the guard bytes are never touched (no write past cap).
 * Under `make asan` the same test also proves there is no out-of-bounds
 * access the guard bytes happen to miss. */
static void test_mutators_respect_bounds(void)
{
    enum { CAP = 64, GUARD = 16, TOTAL = CAP + GUARD };
    ff_rng_t rng;
    ff_dict_t dict;
    ff_mutator_t m;
    uint8_t other[48];
    int trial;

    ff_rng_seed(&rng, 99);
    ff_dict_init(&dict, 0);
    ff_dict_add(&dict, (const uint8_t *)"TOKEN", 5);
    ff_dict_add(&dict, (const uint8_t *)"\xde\xad\xbe\xef", 4);
    ff_mutator_init(&m, &rng, &dict, &dict);
    memset(other, 'X', sizeof other);

    for (trial = 0; trial < 20000; trial++) {
        uint8_t buf[TOTAL];
        size_t len = 1u + (size_t)ff_rng_below(&rng, CAP); /* 1..CAP */
        size_t new_len;
        int op = (int)ff_rng_below(&rng, FF_MUT_COUNT);
        size_t g;

        memset(buf, 'a', sizeof buf);
        memset(buf + CAP, 0xA5, GUARD); /* guard region */

        if (op == FF_MUT_SPLICE) {
            new_len = ff_mutate_splice(&m, buf, len, CAP, other, sizeof other);
        } else if (trial % 3 == 0) {
            new_len = ff_mutate_havoc(&m, buf, len, CAP);
        } else {
            new_len = ff_mutate_one(&m, (ff_mut_op_t)op, buf, len, CAP);
        }
        CHECK(new_len <= CAP);
        for (g = CAP; g < TOTAL; g++) {
            CHECK(buf[g] == 0xA5); /* guard intact: nothing written past cap */
        }
    }
    ff_dict_free(&dict);
}

/* The same seed and the same starting input must give byte-identical havoc
 * output - that is what makes a crash reproducible. */
static void test_mutators_are_reproducible(void)
{
    ff_rng_t ra;
    ff_rng_t rb;
    ff_dict_t empty;
    ff_mutator_t ma;
    ff_mutator_t mb;
    int trial;

    ff_dict_init(&empty, 0);
    ff_rng_seed(&ra, 2026);
    ff_rng_seed(&rb, 2026);
    ff_mutator_init(&ma, &ra, &empty, &empty);
    ff_mutator_init(&mb, &rb, &empty, &empty);

    for (trial = 0; trial < 2000; trial++) {
        uint8_t a[256];
        uint8_t b[256];
        size_t la;
        size_t lb;

        memset(a, (int)(trial & 0xff), sizeof a);
        memset(b, (int)(trial & 0xff), sizeof b);
        la = ff_mutate_havoc(&ma, a, 64, sizeof a);
        lb = ff_mutate_havoc(&mb, b, 64, sizeof b);
        CHECK(la == lb);
        CHECK(memcmp(a, b, la) == 0);
    }
    ff_dict_free(&empty);
}

/* ---- Dictionary -------------------------------------------------------- */

static void test_dict_parsing(void)
{
    ff_dict_t dict;
    uint8_t token[FF_DICT_TOKEN_MAX];
    size_t len = 0;

    ff_dict_init(&dict, 0);
    CHECK(ff_dict_parse_line("# comment", token, &len) == 0);
    CHECK(ff_dict_parse_line("   ", token, &len) == 0);
    CHECK(ff_dict_parse_line("name=\"AND\"", token, &len) == 1);
    CHECK(len == 3 && memcmp(token, "AND", 3) == 0);
    CHECK(ff_dict_parse_line("\"\\x46\\x53\\x45\\x4c\"", token, &len) == 1);
    CHECK(len == 4 && memcmp(token, "FSEL", 4) == 0);
    CHECK(ff_dict_parse_line("\"a\\\"b\"", token, &len) == 1); /* escaped quote */
    CHECK(len == 3 && memcmp(token, "a\"b", 3) == 0);
    CHECK(ff_dict_parse_line("\"unterminated", token, &len) == -1);
    CHECK(ff_dict_parse_line("no quotes", token, &len) == -1);

    /* Add rejects duplicates and empty tokens. */
    CHECK(ff_dict_add(&dict, (const uint8_t *)"AB", 2) == true);
    CHECK(ff_dict_add(&dict, (const uint8_t *)"AB", 2) == false); /* dup */
    CHECK(ff_dict_add(&dict, (const uint8_t *)"", 0) == false);   /* empty */
    CHECK(dict.count == 1);
    ff_dict_free(&dict);
}

/* ---- Corpus ------------------------------------------------------------ */

/* Build a classified trace that marks the given edges. */
static void make_trace(uint8_t *trace, size_t n, const uint32_t *edges, size_t count)
{
    size_t i;
    memset(trace, 0, n);
    for (i = 0; i < count; i++) {
        trace[edges[i]] = 1;
    }
}

static void test_corpus_add_and_favored(void)
{
    enum { MAP = 32 };
    ff_corpus_t corpus;
    uint8_t trace[MAP];
    uint32_t e_a[] = { 1, 2, 3 };
    uint32_t e_b[] = { 3, 4 };
    uint32_t e_c[] = { 1, 2, 3, 4 };

    ff_corpus_init(&corpus, MAP, false); /* cost = length only, deterministic */

    make_trace(trace, MAP, e_a, 3);
    ff_corpus_add(&corpus, (const uint8_t *)"aaa", 3, trace, 0, FF_NO_PARENT, 0, "seed");
    make_trace(trace, MAP, e_b, 2);
    ff_corpus_add(&corpus, (const uint8_t *)"bb", 2, trace, 0, FF_NO_PARENT, 0, "seed");
    make_trace(trace, MAP, e_c, 4);
    ff_corpus_add(&corpus, (const uint8_t *)"cccc", 4, trace, 0, FF_NO_PARENT, 0, "seed");

    CHECK_EQ_U(corpus.count, 3);
    CHECK_EQ_U(corpus.edge_freq[3], 3); /* edge 3 is in all three */
    CHECK_EQ_U(corpus.edge_freq[1], 2);

    ff_corpus_refresh(&corpus);
    /* "bb" (len 2) is the cheapest cover of edge 4, so it must be favored.
     * "aaa" (len 3) is the cheapest cover of edges 1 and 2. "cccc" is the
     * cheapest of nothing, so it should not be favored. */
    CHECK(corpus.entries[1]->favored);  /* bb */
    CHECK(corpus.entries[0]->favored);  /* aaa */
    CHECK(!corpus.entries[2]->favored); /* cccc */

    /* Rarity: edge 4 is rarer (freq 2) than edge 3 (freq 3), and "bb"
     * covers edges 3 and 4. */
    CHECK(corpus.entries[1]->rarity > 0.0);
    ff_corpus_free(&corpus);
}

static void test_corpus_selection_is_weighted(void)
{
    enum { MAP = 64 };
    ff_corpus_t corpus;
    ff_rng_t rng;
    uint8_t trace[MAP];
    uint32_t common[] = { 1, 2 };
    uint32_t rare[] = { 1, 2, 50 };
    long picks_rare = 0;
    int i;

    ff_corpus_init(&corpus, MAP, false);
    ff_rng_seed(&rng, 3);
    /* Entry 0 covers only common edges; entry 1 also covers a rare edge. */
    make_trace(trace, MAP, common, 2);
    ff_corpus_add(&corpus, (const uint8_t *)"x", 1, trace, 0, FF_NO_PARENT, 0, "seed");
    make_trace(trace, MAP, rare, 3);
    ff_corpus_add(&corpus, (const uint8_t *)"y", 1, trace, 0, FF_NO_PARENT, 0, "seed");

    /* Reset the fuzz counts each round so we measure the rarity preference
     * itself, not the deliberate decay that spreads effort over time. */
    ff_corpus_refresh(&corpus); /* compute rarity before reading weights */
    CHECK(ff_corpus_weight(&corpus, corpus.entries[1]) >
          ff_corpus_weight(&corpus, corpus.entries[0]));
    for (i = 0; i < 4000; i++) {
        corpus.entries[0]->times_fuzzed = 0;
        corpus.entries[1]->times_fuzzed = 0;
        picks_rare += (ff_corpus_select(&corpus, &rng) == 1);
    }
    /* The rarer entry should be chosen clearly more than half the time. */
    CHECK(picks_rare > 2400);
    ff_corpus_free(&corpus);
}

/* ---- Triage ------------------------------------------------------------ */

static const char kAsanReport[] =
    "==12345==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602 at pc 0x49\n"
    "READ of size 1 at 0x602000000011 thread T0\n"
    "    #0 0x49b2c1 in parse_record /src/foo.c:57:9\n"
    "    #1 0x49b900 in LLVMFuzzerTestOneInput /src/harness.c:12:3\n"
    "    #2 0x7f0000 in __libc_start_main\n"
    "SUMMARY: AddressSanitizer: heap-buffer-overflow /src/foo.c:57:9 in parse_record\n";

static const char kUbsanReport[] =
    "/src/calc.c:88:17: runtime error: signed integer overflow: 2147483647 + 1 cannot be represented\n"
    "    #0 0x401234 in add_values /src/calc.c:88:17\n"
    "    #1 0x401500 in LLVMFuzzerTestOneInput /src/harness.c:9:3\n";

static void test_triage_parsing(void)
{
    ff_crash_info_t info;
    char summary[256];

    CHECK(ff_triage_parse(kAsanReport, &info));
    CHECK(strcmp(info.tool, "AddressSanitizer") == 0);
    CHECK(strcmp(info.kind, "heap-buffer-overflow") == 0);
    CHECK(strcmp(info.access, "READ") == 0);
    CHECK(info.frame_count >= 2);
    CHECK(strcmp(info.frames[0].key, "parse_record") == 0);
    CHECK(!info.frames[0].system);
    ff_triage_summary(&info, summary, sizeof summary);
    CHECK(strstr(summary, "heap-buffer-overflow") != NULL);
    CHECK(strstr(summary, "parse_record") != NULL);

    CHECK(ff_triage_parse(kUbsanReport, &info));
    CHECK(strcmp(info.tool, "UndefinedBehaviorSanitizer") == 0);
    CHECK(strcmp(info.kind, "signed-integer-overflow") == 0);
    CHECK(strstr(info.location, "calc.c:88:17") != NULL);
}

/* The hash must ignore volatile details (addresses, pid, thread) and the
 * two different bugs must hash differently. */
static void test_triage_hash_is_stable(void)
{
    ff_crash_info_t a;
    ff_crash_info_t b;
    ff_crash_info_t c;
    char variant[sizeof kAsanReport + 32];

    ff_triage_parse(kAsanReport, &a);

    /* Same bug, different pid and addresses -> same hash. */
    memcpy(variant, kAsanReport, sizeof kAsanReport);
    variant[2] = '9'; variant[3] = '9'; variant[4] = '9'; /* change the pid digits */
    ff_triage_parse(variant, &b);
    CHECK(ff_triage_hash(&a) == ff_triage_hash(&b));

    /* A different bug -> different hash. */
    ff_triage_parse(kUbsanReport, &c);
    CHECK(ff_triage_hash(&a) != ff_triage_hash(&c));
}

static void test_triage_fallback_signal(void)
{
    ff_crash_info_t info;
    const char *report = "FUZZFORGE: deadly signal 11 at pc 0x55a1b2 (target+0x1234)\n";

    CHECK(ff_triage_parse(report, &info));
    CHECK(strcmp(info.tool, "signal") == 0);
    CHECK(info.signal == 11);
    CHECK(info.frame_count == 1);
    CHECK(strstr(info.frames[0].key, "target+0x1234") != NULL);
}

void ff_run_logic_tests(void)
{
    RUN_TEST(test_rng_is_deterministic);
    RUN_TEST(test_rng_below_is_in_range);
    RUN_TEST(test_bucketing);
    RUN_TEST(test_classify_in_place);
    RUN_TEST(test_novelty_detection);
    RUN_TEST(test_mutators_respect_bounds);
    RUN_TEST(test_mutators_are_reproducible);
    RUN_TEST(test_dict_parsing);
    RUN_TEST(test_corpus_add_and_favored);
    RUN_TEST(test_corpus_selection_is_weighted);
    RUN_TEST(test_triage_parsing);
    RUN_TEST(test_triage_hash_is_stable);
    RUN_TEST(test_triage_fallback_signal);
}
