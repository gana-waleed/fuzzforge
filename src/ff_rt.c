/*
 * ff_rt.c - the FuzzForge runtime, linked INTO every fuzz target.
 *
 * The target's own code is compiled with
 *     -fsanitize-coverage=trace-pc-guard,trace-cmp
 * which makes the compiler insert a call to __sanitizer_cov_trace_pc_guard()
 * on every edge of the control-flow graph, and a call to
 * __sanitizer_cov_trace_(const_)cmpN() before every integer comparison.
 * This file supplies those callbacks plus main(), and does three jobs:
 *
 *   1. Coverage: every edge gets an index into the shared coverage map, and
 *      every time the edge runs its byte in the map is incremented.
 *   2. Fork server: main() initialises the target ONCE, then forks a fresh
 *      child for every test case. The child starts from the already
 *      initialised process image, so we pay for fork() instead of for
 *      execve() + dynamic linking + sanitizer start-up + harness setup.
 *   3. Comparison tokens: constants the target compares input against are
 *      written to a small table the fuzzer turns into a dictionary.
 *
 * Without the FF_SHM_FD environment variable the runtime runs in standalone
 * mode instead: "./target file1 file2 ..." runs each file once, exactly
 * like a libFuzzer binary does, which is how crashes are reproduced.
 *
 * This file must NOT be compiled with coverage instrumentation (it would
 * call itself), and it is compiled with -fno-builtin so the compiler never
 * turns its copy loops into memcpy()/memcmp() calls: under ASan those calls
 * go through interceptors that call our comparison hooks again.
 */
#define _GNU_SOURCE /* dladdr(), REG_RIP */

#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#include "ff_protocol.h"

/* ---- The libFuzzer-compatible harness interface ---------------------- */

/* Required: one call = one test case. */
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
/* Optional: one-time setup. Weak, so harnesses without it still link and
 * the address simply compares equal to NULL. */
int LLVMFuzzerInitialize(int *argc, char ***argv) __attribute__((weak));
/* Present in every sanitizer runtime; used to detect "built with a
 * sanitizer" so we do not install a competing crash handler. */
void __sanitizer_print_stack_trace(void) __attribute__((weak));

/* ---- Coverage map ---------------------------------------------------- */

/* Until the fuzzer's shared memory is attached (static constructors run
 * before main), edges are counted into this private dummy map. */
static uint8_t ff_dummy_map[FF_MAP_SIZE];
static uint8_t *ff_map = ff_dummy_map;
static ff_shared_t *ff_shm;     /* NULL in standalone mode */
static uint32_t ff_guard_total; /* edges seen across all modules */

/*
 * Called once per instrumented module (executable or shared library) with
 * the array of its 32-bit guard variables, one per edge. We store each
 * edge's map index in its guard. Index 0 is never handed out: it is the
 * "junk" slot, so an uninitialised guard (value 0) cannot fake coverage.
 */
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop)
{
    uint32_t *guard;

    /* The compiler may call this more than once for the same module. */
    if (start == stop || *start != 0) {
        return;
    }
    for (guard = start; guard < stop; guard++) {
        /* Programs with more than 65535 edges wrap around and share map
         * slots (a collision); the fuzzer warns about it. */
        *guard = 1u + (ff_guard_total % (FF_MAP_SIZE - 1u));
        ff_guard_total++;
    }
}

/*
 * The hottest function in the whole system: runs on EVERY edge the target
 * executes. Saturating increment: a counter that wrapped from 255 to 0
 * would make a busy edge look as if it had never run.
 */
void __sanitizer_cov_trace_pc_guard(uint32_t *guard)
{
    uint8_t *counter = &ff_map[*guard];
    *counter = (uint8_t)(*counter + (*counter != 255u));
}

/* ---- Comparison tokens ----------------------------------------------- */

/* Guards against re-entry: a hook must never trigger another hook. */
static int ff_in_hook;

static uint32_t ff_fnv1a32(const uint8_t *data, size_t len)
{
    uint32_t hash = 2166136261u;
    size_t i;

    for (i = 0; i < len; i++) {
        hash = (hash ^ data[i]) * 16777619u;
    }
    return hash;
}

static int ff_bytes_equal(const uint8_t *a, const uint8_t *b, size_t len)
{
    size_t i;

    for (i = 0; i < len; i++) {
        if (a[i] != b[i]) {
            return 0;
        }
    }
    return 1;
}

/* Store one token in the shared table (open addressing, 4 probes). If all
 * probed slots are taken by other tokens the new one is dropped: the table
 * is a cheap hint, not a complete record. */
static void ff_record_token(const uint8_t *data, size_t len, uint8_t kind)
{
    uint32_t hash;
    unsigned probe;
    size_t i;

    if (ff_shm == NULL || !ff_shm->cmp_enabled || len < 2u ||
        len > FF_TOKEN_MAX) {
        return;
    }
    hash = ff_fnv1a32(data, len);
    for (probe = 0; probe < 4u; probe++) {
        ff_token_slot_t *slot = &ff_shm->tokens[(hash + probe) % FF_TOKEN_SLOTS];
        if (slot->len == len && ff_bytes_equal(slot->data, data, len)) {
            return; /* already known */
        }
        if (slot->len == 0u) {
            for (i = 0; i < len; i++) {
                slot->data[i] = data[i];
            }
            slot->kind = kind;
            slot->len = (uint8_t)len; /* last: marks the slot valid */
            return;
        }
    }
}

/* Integer constants are stored little-endian (how x86 loads them from the
 * input); the fuzzer also tries the big-endian form. Values with fewer than
 * two non-zero bytes (0, 1, 10, 256 ...) are skipped: random byte mutations
 * find those easily, and they would flood the table. */
static void ff_record_int(uint64_t value, size_t size)
{
    uint8_t bytes[8];
    unsigned nonzero = 0;
    size_t i;

    for (i = 0; i < size; i++) {
        bytes[i] = (uint8_t)(value >> (8u * i));
        nonzero += (bytes[i] != 0u);
    }
    if (nonzero >= 2u) {
        ff_record_token(bytes, size, FF_TOKEN_KIND_INT);
    }
}

/* By the SanitizerCoverage convention the FIRST argument of a const_cmp
 * callback is the compile-time constant. */
void __sanitizer_cov_trace_const_cmp1(uint8_t arg1, uint8_t arg2)
{
    (void)arg1; /* single bytes: the coverage ladder finds them anyway */
    (void)arg2;
}

void __sanitizer_cov_trace_const_cmp2(uint16_t arg1, uint16_t arg2)
{
    (void)arg2;
    ff_record_int(arg1, 2);
}

void __sanitizer_cov_trace_const_cmp4(uint32_t arg1, uint32_t arg2)
{
    (void)arg2;
    ff_record_int(arg1, 4);
}

void __sanitizer_cov_trace_const_cmp8(uint64_t arg1, uint64_t arg2)
{
    (void)arg2;
    ff_record_int(arg1, 8);
}

/* Comparisons of two run-time values. Using them would need input-to-state
 * correspondence ("cmplog"/RedQueen), which is on the roadmap; they are
 * defined so targets built without a sanitizer runtime still link. */
void __sanitizer_cov_trace_cmp1(uint8_t arg1, uint8_t arg2)
{
    (void)arg1;
    (void)arg2;
}

void __sanitizer_cov_trace_cmp2(uint16_t arg1, uint16_t arg2)
{
    (void)arg1;
    (void)arg2;
}

void __sanitizer_cov_trace_cmp4(uint32_t arg1, uint32_t arg2)
{
    (void)arg1;
    (void)arg2;
}

void __sanitizer_cov_trace_cmp8(uint64_t arg1, uint64_t arg2)
{
    (void)arg1;
    (void)arg2;
}

/* switch (x) { case ... }: cases[0] = number of cases, cases[1] = width in
 * bits, cases[2...] = the case constants. */
void __sanitizer_cov_trace_switch(uint64_t value, uint64_t *cases)
{
    uint64_t i;

    (void)value;
    for (i = 0; i < cases[0]; i++) {
        ff_record_int(cases[2 + i], (size_t)(cases[1] / 8u));
    }
}

/* Length of a C string, but never more than FF_TOKEN_MAX + 1. */
static size_t ff_bounded_strlen(const char *s)
{
    size_t n = 0;

    while (n <= FF_TOKEN_MAX && s[n] != '\0') {
        n++;
    }
    return n;
}

/* The sanitizer runtimes call these weak hooks from their memcmp/strcmp
 * interceptors. We cannot tell which side is the constant, so both are
 * recorded; only MISMATCHES are interesting (on a match the input already
 * contains the token). */
void __sanitizer_weak_hook_memcmp(void *caller_pc, const void *s1,
                                  const void *s2, size_t n, int result)
{
    (void)caller_pc;
    if (result == 0 || ff_in_hook) {
        return;
    }
    ff_in_hook = 1;
    ff_record_token((const uint8_t *)s1, n, FF_TOKEN_KIND_BYTES);
    ff_record_token((const uint8_t *)s2, n, FF_TOKEN_KIND_BYTES);
    ff_in_hook = 0;
}

void __sanitizer_weak_hook_strncmp(void *caller_pc, const char *s1,
                                   const char *s2, size_t n, int result)
{
    size_t len1 = ff_bounded_strlen(s1);
    size_t len2 = ff_bounded_strlen(s2);

    (void)caller_pc;
    if (result == 0 || ff_in_hook) {
        return;
    }
    ff_in_hook = 1;
    ff_record_token((const uint8_t *)s1, len1 < n ? len1 : n, FF_TOKEN_KIND_BYTES);
    ff_record_token((const uint8_t *)s2, len2 < n ? len2 : n, FF_TOKEN_KIND_BYTES);
    ff_in_hook = 0;
}

void __sanitizer_weak_hook_strcmp(void *caller_pc, const char *s1,
                                  const char *s2, int result)
{
    __sanitizer_weak_hook_strncmp(caller_pc, s1, s2, FF_TOKEN_MAX, result);
}

void __sanitizer_weak_hook_strcasecmp(void *caller_pc, const char *s1,
                                      const char *s2, int result)
{
    __sanitizer_weak_hook_strncmp(caller_pc, s1, s2, FF_TOKEN_MAX, result);
}

/* ---- Running one test case ------------------------------------------ */

/* Copies the input into a heap block of EXACTLY its size before calling
 * the harness: then a read of even one byte past the end hits ASan's
 * redzone and is reported, instead of reading the rest of a bigger buffer. */
static int ff_call_harness(const uint8_t *data, size_t len)
{
    uint8_t *copy = malloc(len != 0u ? len : 1u);
    size_t i;
    int ret;

    if (copy == NULL) {
        abort();
    }
    for (i = 0; i < len; i++) {
        copy[i] = data[i];
    }
    ret = LLVMFuzzerTestOneInput(copy, len);
    free(copy);
    return ret;
}

/* ---- Crash reporting for targets WITHOUT a sanitizer ---------------- */

/*
 * Sanitizer builds print a full report themselves. For a plain build we
 * print one line with the signal and the faulting pc as module+offset (an
 * offset stays the same across runs even with ASLR), which the fuzzer's
 * crash triage uses as the fallback signature. snprintf and dladdr are not
 * formally async-signal-safe; acceptable in a process that is about to die.
 */
static void ff_deadly_signal(int sig, siginfo_t *info, void *context)
{
    uintptr_t pc = 0;
    const char *module = "?";
    uintptr_t offset = 0;
    Dl_info dl;
    char line[512];
    int n;

    (void)info;
#if defined(__x86_64__)
    pc = (uintptr_t)((ucontext_t *)context)->uc_mcontext.gregs[REG_RIP];
#else
    (void)context;
#endif
    if (dladdr((void *)pc, &dl) != 0 && dl.dli_fname != NULL) {
        const char *slash = strrchr(dl.dli_fname, '/');
        module = slash != NULL ? slash + 1 : dl.dli_fname;
        offset = pc - (uintptr_t)dl.dli_fbase;
    }
    n = snprintf(line, sizeof line,
                 "FUZZFORGE: deadly signal %d at pc 0x%lx (%s+0x%lx)\n", sig,
                 (unsigned long)pc, module, (unsigned long)offset);
    if (n > 0) {
        ssize_t ignored = write(STDERR_FILENO, line, (size_t)n);
        (void)ignored;
    }
    signal(sig, SIG_DFL);
    raise(sig);
}

static void ff_install_crash_handler(void)
{
    static const int signals[] = { SIGSEGV, SIGBUS, SIGILL, SIGFPE, SIGABRT };
    struct sigaction sa;
    size_t i;

    if (__sanitizer_print_stack_trace != NULL) {
        return; /* a sanitizer is present and reports crashes better */
    }
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = ff_deadly_signal;
    sa.sa_flags = SA_SIGINFO;
    for (i = 0; i < sizeof signals / sizeof signals[0]; i++) {
        sigaction(signals[i], &sa, NULL);
    }
}

/* ---- Fork-server mode -------------------------------------------------- */

static int ff_write_u32(int fd, uint32_t value)
{
    return write(fd, &value, sizeof value) == (ssize_t)sizeof value ? 0 : -1;
}

/* The child: run the input the fuzzer placed in shared memory, then leave
 * with _exit() so no atexit handler or static destructor of the parent's
 * state runs once per test case. */
static void ff_child_run(void)
{
    close(FF_CTL_FD);
    close(FF_ST_FD);
    ff_shm->harness_ret = ff_call_harness(ff_shm->input, ff_shm->input_len);
    _exit(0);
}

/*
 * The fork server loop. The parent never runs the harness itself: it only
 * waits for "go", forks, reports the child's pid (so the fuzzer can kill
 * it on a timeout) and then the child's wait status.
 */
static void ff_forkserver_loop(void)
{
    if (ff_write_u32(FF_ST_FD, FF_HELLO_MAGIC) != 0) {
        _exit(1); /* nobody is listening */
    }
    for (;;) {
        uint32_t command;
        pid_t child;
        int status = 0;

        if (read(FF_CTL_FD, &command, sizeof command) != (ssize_t)sizeof command) {
            _exit(0); /* the fuzzer closed the pipe: we are done */
        }
        child = fork();
        if (child < 0) {
            _exit(1);
        }
        if (child == 0) {
            ff_child_run();
        }
        if (ff_write_u32(FF_ST_FD, (uint32_t)child) != 0) {
            _exit(1);
        }
        while (waitpid(child, &status, 0) < 0) {
            if (errno != EINTR) {
                _exit(1);
            }
        }
        if (ff_write_u32(FF_ST_FD, (uint32_t)status) != 0) {
            _exit(1);
        }
    }
}

/* Maps the shared region whose descriptor the fuzzer passed in the
 * environment. Returns 0 on success. */
static int ff_attach_shared(const char *fd_text)
{
    int fd = atoi(fd_text);
    void *mem = mmap(NULL, sizeof(ff_shared_t), PROT_READ | PROT_WRITE,
                     MAP_SHARED, fd, 0);

    if (mem == MAP_FAILED) {
        return -1;
    }
    ff_shm = mem;
    if (ff_shm->magic != FF_SHM_MAGIC) {
        return -1;
    }
    ff_shm->guard_count = ff_guard_total;
    ff_map = ff_shm->map;
    close(fd);
    return 0;
}

/* ---- Standalone mode: replay files ------------------------------------ */

static int ff_run_file(const char *path)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data = NULL;
    size_t len = 0;
    size_t cap = 0;
    size_t got;

    if (file == NULL) {
        fprintf(stderr, "ff_rt: cannot open %s\n", path);
        return -1;
    }
    do {
        if (len == cap) {
            uint8_t *bigger;
            cap = cap != 0u ? cap * 2u : 4096u;
            bigger = realloc(data, cap);
            if (bigger == NULL) {
                fclose(file);
                free(data);
                return -1;
            }
            data = bigger;
        }
        got = fread(data + len, 1, cap - len, file);
        len += got;
    } while (got != 0u);
    fclose(file);

    fprintf(stderr, "ff_rt: running %s (%zu bytes)\n", path, len);
    ff_call_harness(data, len);
    fprintf(stderr, "ff_rt: %s finished without a crash\n", path);
    free(data);
    return 0;
}

/* Arguments starting with '-' are skipped (libFuzzer-style flags such as
 * -runs=1 do not apply); a directory runs every regular file inside it. */
static int ff_run_path(const char *path)
{
    struct stat st;
    DIR *dir;
    struct dirent *entry;
    char child[4096];
    int failures = 0;

    if (stat(path, &st) != 0) {
        fprintf(stderr, "ff_rt: cannot stat %s\n", path);
        return 1;
    }
    if (!S_ISDIR(st.st_mode)) {
        return ff_run_file(path) != 0;
    }
    dir = opendir(path);
    if (dir == NULL) {
        return 1;
    }
    while ((entry = readdir(dir)) != NULL) {
        if (entry->d_name[0] == '.') {
            continue;
        }
        snprintf(child, sizeof child, "%s/%s", path, entry->d_name);
        if (stat(child, &st) == 0 && S_ISREG(st.st_mode)) {
            failures += ff_run_file(child) != 0;
        }
    }
    closedir(dir);
    return failures != 0;
}

int main(int argc, char **argv)
{
    const char *shm_fd = getenv(FF_ENV_SHM_FD);
    int i;
    int failures = 0;

    ff_install_crash_handler();
    if (shm_fd != NULL && ff_attach_shared(shm_fd) != 0) {
        fprintf(stderr, "ff_rt: cannot attach the fuzzer's shared memory\n");
        return 1;
    }
    /* Initialise once, BEFORE forking: every child inherits the result. */
    if (LLVMFuzzerInitialize != NULL) {
        LLVMFuzzerInitialize(&argc, &argv);
    }
    if (ff_shm != NULL) {
        ff_forkserver_loop(); /* never returns */
    }

    if (argc < 2) {
        fprintf(stderr,
                "This is a FuzzForge target. Run it under the fuzzer:\n"
                "  fuzzforge fuzz -i SEEDS -o OUT -- %s\n"
                "or replay inputs directly:\n"
                "  %s FILE_OR_DIR...\n", argv[0], argv[0]);
        return 1;
    }
    for (i = 1; i < argc; i++) {
        if (argv[i][0] != '-') {
            failures += ff_run_path(argv[i]);
        }
    }
    return failures != 0;
}
