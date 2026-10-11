/*
 * executor.h - running the target: the fuzzer side of the fork server.
 *
 * Start-up (once):
 *   1. create the shared region (memfd + mmap) and the two pipes;
 *   2. fork + execve the target with the pipes on fds 198/199, stdout on
 *      /dev/null, stderr on a capture file, FF_SHM_FD in the environment
 *      and sanitizer options that make every finding a clean exit code;
 *   3. wait for the runtime's "hello".
 *
 * Per test case:
 *   copy input into shared memory, clear the coverage map, write "go",
 *   read the child's pid, wait (poll with a timeout) for its status, kill
 *   it with SIGKILL if it is too slow, then classify the status.
 */
#ifndef FF_EXECUTOR_H
#define FF_EXECUTOR_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#include "ff_protocol.h"

/* Every sanitizer finding exits with this code (set via ASAN_OPTIONS and
 * UBSAN_OPTIONS), which separates "bug found" from "target exited 1". */
#define FF_SANITIZER_EXITCODE 77

typedef enum {
    FF_RUN_OK = 0,
    FF_RUN_CRASH,   /* deadly signal or sanitizer report */
    FF_RUN_TIMEOUT, /* killed after timeout_ms */
    FF_RUN_ERROR    /* the fork server itself failed */
} ff_run_result_t;

typedef struct {
    char **argv;          /* target command line (not owned) */
    unsigned timeout_ms;  /* per-input time limit */
    bool symbolize;       /* ask sanitizers for function names (slow) */
    bool cmp_tokens;      /* runtime records comparison tokens */
    unsigned mem_limit_mb;/* sanitizer allocation limit, 0 = none */
} ff_exec_config_t;

typedef struct {
    ff_exec_config_t config;
    ff_shared_t *shm;
    int shm_fd;
    int ctl_fd;          /* we write "go" here */
    int st_fd;           /* we read pid / status here */
    int stderr_fd;       /* the target's stderr (a memfd) */
    pid_t server_pid;
    size_t map_used;     /* map bytes worth scanning (multiple of 8) */
    uint32_t guard_count;
    /* Results of the last run. */
    int last_status;     /* raw waitpid() status */
    uint64_t last_exec_ns;
    bool last_timed_out;
    uint64_t restarts;   /* fork server restarts (should stay 0) */
} ff_executor_t;

/* Returns 0 on success; on failure writes a message to err. */
int ff_exec_start(ff_executor_t *ex, const ff_exec_config_t *config, char *err, size_t err_len);
void ff_exec_stop(ff_executor_t *ex);

/* Runs one input. Afterwards ex->shm->map holds the raw hit counts. */
ff_run_result_t ff_exec_run(ff_executor_t *ex, const uint8_t *data, size_t len);

/* Copies what the last run wrote to stderr (NUL-terminated). Returns the
 * number of bytes copied. */
size_t ff_exec_read_stderr(ff_executor_t *ex, char *out, size_t out_len);

/* Runs the target once in standalone mode on a file ("target FILE") with
 * symbolized sanitizer output, capturing stderr into a malloc'd string.
 * Used to produce readable reports for crashes already found. */
char *ff_exec_replay_symbolized(const ff_exec_config_t *config, const char *input_path,
                                int *status);

/* Human-readable description of a wait status ("exit 0", "SIGSEGV" ...). */
void ff_exec_describe_status(int status, char *out, size_t out_len);

#endif /* FF_EXECUTOR_H */
