/*
 * ff_protocol.h - the contract between the fuzzer and the target runtime.
 *
 * Two programs share this header:
 *   - the fuzzer (fuzzforge), which creates the shared memory and drives
 *     the target;
 *   - the runtime (ff_rt.c), which is linked INTO the target and fills the
 *     coverage map while the target runs.
 *
 * They talk through two channels:
 *   1. One shared-memory region (ff_shared_t): the coverage map, the test
 *      input and a few status fields. Shared memory is used because it costs
 *      nothing per byte: the target writes edge counters with plain stores
 *      and the fuzzer reads them without any copying or system call.
 *   2. Two pipes on fixed descriptor numbers (the "fork server" protocol):
 *      the fuzzer writes a 4-byte "go" on FF_CTL_FD, the target answers with
 *      the child pid and then the child's wait status on FF_ST_FD.
 */
#ifndef FF_PROTOCOL_H
#define FF_PROTOCOL_H

#include <stdint.h>

/* Coverage map: one byte (a saturating hit counter) per instrumented edge.
 * 64 KiB is AFL's classic size: large enough that collisions are rare for
 * programs with tens of thousands of edges, small enough to stay in L2
 * cache, which matters because the fuzzer scans it after every run. */
#define FF_MAP_SIZE_POW2 16u
#define FF_MAP_SIZE      (1u << FF_MAP_SIZE_POW2)

/* Largest test case the shared input buffer can hold (1 MiB). */
#define FF_MAX_INPUT (1u << 20)

/* Fixed descriptor numbers for the fork-server pipes (AFL uses the same
 * pair). High numbers so they never clash with what the target opens. */
#define FF_CTL_FD 198 /* fuzzer -> target: "run one input" */
#define FF_ST_FD  199 /* target -> fuzzer: pid, then wait status */

/* Environment variable carrying the shared-memory file descriptor. When it
 * is absent the runtime runs in standalone mode (replays files). */
#define FF_ENV_SHM_FD "FF_SHM_FD"

#define FF_SHM_MAGIC   0x46465348u /* "FFSH" */
#define FF_HELLO_MAGIC 0x46464f4bu /* "FFOK": fork server is ready */

/* Comparison tokens ("auto-dictionary"). The runtime records constants the
 * target compares input against (e.g. the 4-byte magic of a file format);
 * the fuzzer harvests them and inserts them into inputs. */
#define FF_TOKEN_SLOTS 512u
#define FF_TOKEN_MAX   32u

enum {
    FF_TOKEN_KIND_BYTES = 1, /* from memcmp/strcmp: use as-is */
    FF_TOKEN_KIND_INT   = 2  /* from an integer compare: try both byte orders */
};

typedef struct {
    uint8_t len;  /* 0 = empty slot; written LAST so a reader never sees a
                     half-written token as valid */
    uint8_t kind; /* FF_TOKEN_KIND_* */
    uint8_t data[FF_TOKEN_MAX];
} ff_token_slot_t;

typedef struct {
    uint32_t magic;       /* FF_SHM_MAGIC, set by the fuzzer */
    uint32_t guard_count; /* instrumented edges in the target (runtime) */
    uint32_t cmp_enabled; /* fuzzer: 1 = record comparison tokens */
    uint32_t input_len;   /* fuzzer: length of the current test case */
    int32_t  harness_ret; /* runtime: LLVMFuzzerTestOneInput's return */
    uint32_t reserved;
    ff_token_slot_t tokens[FF_TOKEN_SLOTS];
    /* Aligned so the fuzzer can scan the map 8 bytes at a time. */
    _Alignas(64) uint8_t map[FF_MAP_SIZE];
    _Alignas(64) uint8_t input[FF_MAX_INPUT];
} ff_shared_t;

#endif /* FF_PROTOCOL_H */
