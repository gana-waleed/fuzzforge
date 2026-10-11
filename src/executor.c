/*
 * executor.c - starting the target's fork server and running inputs.
 * See executor.h for the protocol.
 */
#define _GNU_SOURCE /* memfd_create */

#include "executor.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

#include "util.h"

extern char **environ;

/* How long the target may take to start (ASan start-up plus the harness's
 * LLVMFuzzerInitialize). Generous: this happens once. */
#define FF_STARTUP_TIMEOUT_MS 20000

/* ---- Environment ------------------------------------------------------ */

/*
 * Sanitizer options for the target. The important ones:
 *   exitcode=77            every finding exits with one known code;
 *   symbolize=0            no llvm-symbolizer per crash while fuzzing
 *                          (frames become module+offset, still stable);
 *   detect_leaks=0         leak checks at every exit would dominate the
 *                          run time of small inputs;
 *   handle_abort=1         abort() (e.g. a failed assert or an uncaught
 *                          C++ exception) also gets a stack trace;
 *   halt_on_error=1        UBSan stops at the first problem instead of
 *                          printing and carrying on.
 * Options the user already set in ASAN_OPTIONS / UBSAN_OPTIONS are
 * appended AFTER ours, and the sanitizers let later values win.
 */
static char *ff_make_option_var(const char *name, const char *ours, const char *user)
{
    ff_sbuf_t sb;

    ff_sb_init(&sb);
    ff_sb_printf(&sb, "%s=%s", name, ours);
    if (user != NULL && user[0] != '\0') {
        ff_sb_printf(&sb, ":%s", user);
    }
    return sb.data; /* ownership passes to the caller */
}

static bool ff_env_is(const char *entry, const char *name)
{
    size_t n = strlen(name);
    return strncmp(entry, name, n) == 0 && entry[n] == '=';
}

/* Builds the target's environment. shm_fd < 0 means standalone mode. */
static char **ff_build_env(const ff_exec_config_t *config, int shm_fd)
{
    size_t count = 0;
    size_t used = 0;
    char **env;
    char asan[256];
    char ubsan[128];
    size_t i;

    while (environ[count] != NULL) {
        count++;
    }
    env = ff_xcalloc(count + 4u, sizeof *env);
    for (i = 0; i < count; i++) {
        if (ff_env_is(environ[i], "ASAN_OPTIONS") || ff_env_is(environ[i], "UBSAN_OPTIONS") ||
            ff_env_is(environ[i], FF_ENV_SHM_FD)) {
            continue;
        }
        env[used++] = ff_xstrdup(environ[i]);
    }
    snprintf(asan, sizeof asan,
             "exitcode=%d:abort_on_error=0:symbolize=%d:detect_leaks=0:handle_abort=1:"
             "handle_segv=1:handle_sigbus=1:handle_sigill=1:handle_sigfpe=1:"
             "allocator_may_return_null=0:print_summary=1%s",
             FF_SANITIZER_EXITCODE, config->symbolize ? 1 : 0,
             config->mem_limit_mb != 0u ? ":max_allocation_size_mb=" : "");
    if (config->mem_limit_mb != 0u) {
        size_t n = strlen(asan);
        snprintf(asan + n, sizeof asan - n, "%u", config->mem_limit_mb);
    }
    snprintf(ubsan, sizeof ubsan,
             "halt_on_error=1:exitcode=%d:print_stacktrace=1:symbolize=%d:print_summary=1",
             FF_SANITIZER_EXITCODE, config->symbolize ? 1 : 0);
    env[used++] = ff_make_option_var("ASAN_OPTIONS", asan, getenv("ASAN_OPTIONS"));
    env[used++] = ff_make_option_var("UBSAN_OPTIONS", ubsan, getenv("UBSAN_OPTIONS"));
    if (shm_fd >= 0) {
        char value[64];
        snprintf(value, sizeof value, "%s=%d", FF_ENV_SHM_FD, shm_fd);
        env[used++] = ff_xstrdup(value);
    }
    env[used] = NULL;
    return env;
}

static void ff_free_env(char **env)
{
    size_t i;

    for (i = 0; env[i] != NULL; i++) {
        free(env[i]);
    }
    free(env);
}

/* ---- Pipe helpers ------------------------------------------------------ */

/* Waits up to timeout_ms for fd to become readable. 1 = readable,
 * 0 = timed out, -1 = error. Retries on EINTR (e.g. SIGWINCH). */
static int ff_wait_readable(int fd, unsigned timeout_ms)
{
    struct pollfd pfd;
    int ready;

    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    do {
        ready = poll(&pfd, 1, (int)timeout_ms);
    } while (ready < 0 && errno == EINTR);
    return ready;
}

static int ff_read_u32(int fd, uint32_t *value, unsigned timeout_ms)
{
    ssize_t got;

    if (ff_wait_readable(fd, timeout_ms) != 1) {
        return -1;
    }
    do {
        got = read(fd, value, sizeof *value);
    } while (got < 0 && errno == EINTR);
    return got == (ssize_t)sizeof *value ? 0 : -1;
}

/* ---- Start / stop ------------------------------------------------------ */

static int ff_open_devnull(void)
{
    return open("/dev/null", O_RDWR);
}

/* Child side of the start-up fork: wire up the descriptors and exec. */
static void ff_exec_child(char **argv, char **env, int ctl_read, int st_write, int stderr_fd)
{
    int devnull = ff_open_devnull();

    /* Own process group, so stopping the fuzzer can kill the fork server
     * AND any test-case child still running. */
    setpgid(0, 0);
    if (dup2(ctl_read, FF_CTL_FD) < 0 || dup2(st_write, FF_ST_FD) < 0 ||
        (devnull >= 0 && dup2(devnull, STDOUT_FILENO) < 0) ||
        dup2(stderr_fd, STDERR_FILENO) < 0) {
        _exit(127);
    }
    if (devnull >= 0) {
        dup2(devnull, STDIN_FILENO);
    }
    execve(argv[0], argv, env);
    fprintf(stderr, "fuzzforge: cannot execute %s: %s\n", argv[0], strerror(errno));
    _exit(127);
}

int ff_exec_start(ff_executor_t *ex, const ff_exec_config_t *config, char *err, size_t err_len)
{
    int ctl[2];
    int st[2];
    char **env;
    uint32_t hello = 0;

    memset(ex, 0, sizeof *ex);
    ex->config = *config;
    ex->ctl_fd = ex->st_fd = ex->stderr_fd = ex->shm_fd = -1;
    /* A dead fork server must not kill the fuzzer through SIGPIPE; the
     * failed write is detected and handled instead. */
    signal(SIGPIPE, SIG_IGN);

    /* memfd: anonymous shared memory with a file descriptor that survives
     * execve(), so the target can map the same pages. */
    ex->shm_fd = memfd_create("fuzzforge-shm", 0);
    ex->stderr_fd = memfd_create("fuzzforge-stderr", 0);
    if (ex->shm_fd < 0 || ex->stderr_fd < 0 ||
        ftruncate(ex->shm_fd, (off_t)sizeof(ff_shared_t)) != 0) {
        snprintf(err, err_len, "cannot create shared memory: %s", strerror(errno));
        return -1;
    }
    ex->shm = mmap(NULL, sizeof(ff_shared_t), PROT_READ | PROT_WRITE, MAP_SHARED, ex->shm_fd, 0);
    if (ex->shm == MAP_FAILED) {
        ex->shm = NULL;
        snprintf(err, err_len, "cannot map shared memory: %s", strerror(errno));
        return -1;
    }
    ex->shm->magic = FF_SHM_MAGIC;
    ex->shm->cmp_enabled = config->cmp_tokens ? 1u : 0u;

    if (pipe2(ctl, O_CLOEXEC) != 0 || pipe2(st, O_CLOEXEC) != 0) {
        snprintf(err, err_len, "cannot create pipes: %s", strerror(errno));
        return -1;
    }
    env = ff_build_env(config, ex->shm_fd);
    ex->server_pid = fork();
    if (ex->server_pid < 0) {
        ff_free_env(env);
        snprintf(err, err_len, "fork failed: %s", strerror(errno));
        return -1;
    }
    if (ex->server_pid == 0) {
        ff_exec_child(config->argv, env, ctl[0], st[1], ex->stderr_fd);
    }
    ff_free_env(env);
    close(ctl[0]);
    close(st[1]);
    ex->ctl_fd = ctl[1];
    ex->st_fd = st[0];

    if (ff_read_u32(ex->st_fd, &hello, FF_STARTUP_TIMEOUT_MS) != 0 || hello != FF_HELLO_MAGIC) {
        char output[512];
        size_t n = ff_exec_read_stderr(ex, output, sizeof output);
        snprintf(err, err_len,
                 "the target did not start a fork server. Is it linked with the "
                 "FuzzForge runtime (ff_rt.o)?%s%.*s",
                 n != 0u ? "\nTarget output:\n" : "", (int)n, output);
        ff_exec_stop(ex);
        return -1;
    }
    ex->guard_count = ex->shm->guard_count;
    if (ex->guard_count == 0u) {
        snprintf(err, err_len, "the target has no coverage instrumentation "
                               "(compile it with -fsanitize-coverage=trace-pc-guard)");
        ff_exec_stop(ex);
        return -1;
    }
    /* Only the slots the target can use need scanning after each run:
     * a big speed-up for targets with far fewer edges than 64 Ki. */
    ex->map_used = ((size_t)ex->guard_count + 1u + 7u) & ~(size_t)7u;
    if (ex->map_used > FF_MAP_SIZE) {
        ex->map_used = FF_MAP_SIZE;
    }
    return 0;
}

void ff_exec_stop(ff_executor_t *ex)
{
    if (ex->ctl_fd >= 0) {
        close(ex->ctl_fd); /* the fork server exits when "go" reads EOF */
        ex->ctl_fd = -1;
    }
    if (ex->server_pid > 0) {
        kill(-ex->server_pid, SIGKILL);
        kill(ex->server_pid, SIGKILL);
        waitpid(ex->server_pid, NULL, 0);
        ex->server_pid = 0;
    }
    if (ex->st_fd >= 0) {
        close(ex->st_fd);
        ex->st_fd = -1;
    }
    if (ex->shm != NULL) {
        munmap(ex->shm, sizeof(ff_shared_t));
        ex->shm = NULL;
    }
    if (ex->shm_fd >= 0) {
        close(ex->shm_fd);
        ex->shm_fd = -1;
    }
    if (ex->stderr_fd >= 0) {
        close(ex->stderr_fd);
        ex->stderr_fd = -1;
    }
}

/* Restart after the fork server died (it should not, but a target can
 * corrupt its own parent process through shared resources). */
static int ff_exec_restart(ff_executor_t *ex)
{
    ff_exec_config_t config = ex->config;
    uint64_t restarts = ex->restarts + 1u;
    char err[1024];

    ff_exec_stop(ex);
    if (ff_exec_start(ex, &config, err, sizeof err) != 0) {
        ff_warn("fork server restart failed: %s", err);
        return -1;
    }
    ex->restarts = restarts;
    return 0;
}

/* ---- Running one input --------------------------------------------------- */

static ff_run_result_t ff_classify_status(const ff_executor_t *ex)
{
    int status = ex->last_status;

    if (ex->last_timed_out) {
        return FF_RUN_TIMEOUT;
    }
    if (WIFSIGNALED(status)) {
        return FF_RUN_CRASH; /* we did not kill it, so it died on its own */
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == FF_SANITIZER_EXITCODE) {
        return FF_RUN_CRASH;
    }
    return FF_RUN_OK;
}

ff_run_result_t ff_exec_run(ff_executor_t *ex, const uint8_t *data, size_t len)
{
    uint32_t command = 1;
    uint32_t child = 0;
    uint32_t status = 0;
    uint64_t start;
    int ready;

    if (ex->shm == NULL && ff_exec_restart(ex) != 0) {
        return FF_RUN_ERROR;
    }
    if (len > FF_MAX_INPUT) {
        len = FF_MAX_INPUT;
    }
    memcpy(ex->shm->input, data, len);
    ex->shm->input_len = (uint32_t)len;
    ex->shm->harness_ret = 0;
    memset(ex->shm->map, 0, ex->map_used);
    /* The target's stderr shares this file offset: rewinding it here means
     * the next run's output starts at byte 0 of the capture file. */
    lseek(ex->stderr_fd, 0, SEEK_SET);
    ex->last_timed_out = false;

    start = ff_now_ns();
    if (write(ex->ctl_fd, &command, sizeof command) != (ssize_t)sizeof command ||
        ff_read_u32(ex->st_fd, &child, FF_STARTUP_TIMEOUT_MS) != 0) {
        ff_exec_restart(ex);
        return FF_RUN_ERROR;
    }
    ready = ff_wait_readable(ex->st_fd, ex->config.timeout_ms);
    if (ready == 0) {
        /* Too slow: kill the child. The fork server still reports its
         * (SIGKILL) status, which we read below to stay in sync. */
        kill((pid_t)child, SIGKILL);
        ex->last_timed_out = true;
    }
    if (ff_read_u32(ex->st_fd, &status, FF_STARTUP_TIMEOUT_MS) != 0) {
        ff_exec_restart(ex);
        return FF_RUN_ERROR;
    }
    ex->last_exec_ns = ff_now_ns() - start;
    ex->last_status = (int)status;
    ex->shm->map[0] = 0; /* the runtime's junk slot */
    return ff_classify_status(ex);
}

size_t ff_exec_read_stderr(ff_executor_t *ex, char *out, size_t out_len)
{
    off_t end;
    ssize_t got;

    if (out_len == 0u) {
        return 0;
    }
    out[0] = '\0';
    if (ex->stderr_fd < 0) {
        return 0;
    }
    end = lseek(ex->stderr_fd, 0, SEEK_CUR);
    if (end <= 0) {
        return 0;
    }
    if ((size_t)end > out_len - 1u) {
        end = (off_t)(out_len - 1u);
    }
    got = pread(ex->stderr_fd, out, (size_t)end, 0);
    if (got < 0) {
        return 0;
    }
    out[got] = '\0';
    return (size_t)got;
}

/* ---- One-shot symbolized replay ----------------------------------------- */

char *ff_exec_replay_symbolized(const ff_exec_config_t *config, const char *input_path,
                                int *status)
{
    ff_exec_config_t replay = *config;
    unsigned timeout_ms = config->timeout_ms * 10u < 30000u ? 30000u : config->timeout_ms * 10u;
    size_t argc = 0;
    char **argv;
    char **env;
    int out[2];
    pid_t pid;
    ff_sbuf_t sb;
    uint64_t deadline;

    replay.symbolize = true;
    while (config->argv[argc] != NULL) {
        argc++;
    }
    argv = ff_xcalloc(argc + 2u, sizeof *argv);
    memcpy(argv, config->argv, argc * sizeof *argv);
    argv[argc] = (char *)input_path; /* execve does not modify argv */
    *status = -1;

    if (pipe2(out, O_CLOEXEC) != 0) {
        free(argv);
        return NULL;
    }
    env = ff_build_env(&replay, -1);
    pid = fork();
    if (pid == 0) {
        int devnull = ff_open_devnull();
        setpgid(0, 0);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            dup2(devnull, STDOUT_FILENO);
        }
        dup2(out[1], STDERR_FILENO);
        execve(argv[0], argv, env);
        _exit(127);
    }
    ff_free_env(env);
    free(argv);
    close(out[1]);
    if (pid < 0) {
        close(out[0]);
        return NULL;
    }

    ff_sb_init(&sb);
    deadline = ff_now_ns() + (uint64_t)timeout_ms * 1000000ull;
    for (;;) {
        char chunk[4096];
        ssize_t got;
        uint64_t now = ff_now_ns();

        if (now >= deadline || ff_wait_readable(out[0], (unsigned)((deadline - now) / 1000000ull)) != 1) {
            kill(-pid, SIGKILL);
            kill(pid, SIGKILL);
            break;
        }
        got = read(out[0], chunk, sizeof chunk);
        if (got <= 0) {
            break; /* EOF: the target exited */
        }
        ff_sb_append(&sb, chunk, (size_t)got);
    }
    close(out[0]);
    waitpid(pid, status, 0);
    return sb.data;
}

void ff_exec_describe_status(int status, char *out, size_t out_len)
{
    static const struct {
        int number;
        const char *name;
    } names[] = { { SIGSEGV, "SIGSEGV" }, { SIGABRT, "SIGABRT" }, { SIGBUS, "SIGBUS" },
                  { SIGILL, "SIGILL" },   { SIGFPE, "SIGFPE" },   { SIGKILL, "SIGKILL" },
                  { SIGTRAP, "SIGTRAP" } };
    size_t i;

    if (WIFEXITED(status)) {
        snprintf(out, out_len, "exit %d%s", WEXITSTATUS(status),
                 WEXITSTATUS(status) == FF_SANITIZER_EXITCODE ? " (sanitizer report)" : "");
        return;
    }
    if (WIFSIGNALED(status)) {
        for (i = 0; i < sizeof names / sizeof names[0]; i++) {
            if (names[i].number == WTERMSIG(status)) {
                snprintf(out, out_len, "signal %s", names[i].name);
                return;
            }
        }
        snprintf(out, out_len, "signal %d", WTERMSIG(status));
        return;
    }
    snprintf(out, out_len, "status 0x%x", (unsigned)status);
}
