# How FuzzForge works

This is the long version: the ideas behind coverage-guided fuzzing and how
each one is implemented in this repository, file by file, followed by ten
interview questions with answers. If you only want to run it, see the
[README](../README.md).

---

## 1. What a fuzzer is trying to do

A fuzzer feeds a program a flood of inputs and watches for crashes. The
naive version - generate random bytes, run, repeat - is almost useless on
any real parser: the first few bytes have to be a valid header, or the
program rejects the input immediately and the same shallow code runs every
time. Random testing explores a vanishingly small part of the program.

**Coverage-guided** fuzzing fixes this with one feedback loop:

> Keep an input when it makes the program do something it has not done
> before (reach a new edge in its control-flow graph). Mutate the inputs you
> kept. Repeat.

That single rule turns a flat random search into a staircase. An input that
gets the first byte of a magic number right reaches one new branch; it is
kept, mutated, and now the second byte can be discovered, and so on. The
fuzzer effectively reverse-engineers the input format one decision at a time,
guided entirely by which branches run.

The three things a coverage-guided fuzzer needs, then, are:

1. a way to **measure** which edges an input exercised (instrumentation +
   a coverage map);
2. a way to **run** inputs fast and detect crashes (the fork server +
   sanitizers);
3. a way to **generate** new inputs from old ones (the mutator + corpus
   scheduler).

The rest of this document is those three things.

---

## 2. Measuring coverage: SanitizerCoverage instrumentation

### What the compiler inserts

When a target is built with

```
clang -fsanitize-coverage=trace-pc-guard target.c
```

the compiler finds every **edge** of the control-flow graph - roughly, every
place control can branch - and inserts a call to a function we provide:

```c
void __sanitizer_cov_trace_pc_guard(uint32_t *guard);
```

at the start of each such basic block, passing a pointer to a distinct 32-bit
"guard" variable for that edge. It also emits one call, once, to

```c
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop);
```

handing us the whole array of guards for the module. We own both functions;
they live in **`src/ff_rt.c`**, the runtime that is linked into every target.

The beauty of this scheme is that the compiler does the hard part (finding
the edges). We just decide what to record. In `trace_pc_guard_init` we give
each guard a small integer - an index into a coverage map. In
`trace_pc_guard` we increment the map slot that guard points at:

```c
void __sanitizer_cov_trace_pc_guard(uint32_t *guard) {
    uint8_t *counter = &ff_map[*guard];
    *counter = (uint8_t)(*counter + (*counter != 255u)); /* saturating */
}
```

This runs on *every edge the program executes*, so it is the single hottest
piece of code in the whole system. It must be tiny.

### The coverage map

The map (`ff_shared_t::map` in `src/ff_protocol.h`) is a fixed 64 KiB array,
one byte per edge. 64 KiB is AFL's classic size: large enough that two
different edges rarely collide onto the same byte, small enough to stay in L2
cache so the fuzzer can scan it after every run.

Index 0 is never used for a real edge - it is a "junk" slot, so an
uninitialised guard (value 0) cannot masquerade as coverage.

### Edge coverage and hit-count bucketing

Recording *whether* an edge ran is not enough; *how often* often matters. A
loop that runs 1 time vs 2 times vs 1000 times is usually different behaviour
worth exploring. But exact counts are too noisy - a loop running 1000 vs 1001
times is not new behaviour, and treating it as new would fill the corpus with
near-duplicates.

AFL's answer, which FuzzForge copies, is **bucketing** (`src/coverage.c`,
`ff_cov_bucket`): a raw count is collapsed to one of eight buckets, each a
single bit:

| hits | 1 | 2 | 3 | 4-7 | 8-15 | 16-31 | 32-127 | 128+ |
|------|---|---|---|-----|------|-------|--------|------|
| bit  | 1 | 2 | 4 | 8   | 16   | 32    | 64     | 128  |

So "ran once" and "ran twice" are distinguished, but "ran 40 times" and "ran
41 times" are the same bucket. Each bucket being a single bit is what makes
the novelty test a cheap bitwise AND.

### Novelty detection

A second map, the **virgin map** (`fz->virgin`), starts all `0xFF` and
remembers, per edge, which bucket bits have *not* been seen yet. After a run
we classify the trace into buckets, then (`ff_cov_update_virgin`):

```c
if (trace[i] & virgin[i]) {        /* this input set a bit still unseen */
    novelty = (virgin[i] == 0xFF)  /* edge never hit at all before? */
              ? NEW_EDGE : NEW_BUCKET;
    virgin[i] &= ~trace[i];        /* mark those bits seen */
}
```

If anything was novel, the input earned its place in the corpus. The loop
reads the map eight bytes at a time and skips whole zero words, because for
any one input most of the 64 KiB map is zero.

---

## 3. Running inputs fast: the fork server

### Why not just exec the target each time?

The simplest executor would `fork` + `execve` the target for every test
case. But `execve` is expensive: the OS throws away the address space,
re-reads the binary, re-runs the dynamic linker, re-initialises the C++
runtime and the sanitizer runtime, and re-runs any `LLVMFuzzerInitialize`
setup - all before a single byte of the input is parsed. For a small parser
that setup can dwarf the actual work.

### The trick

The **fork server** pays that cost once. The target, under our runtime's
`main` (`src/ff_rt.c`), initialises itself and then **forks a fresh child for
each test case** from the already-initialised image. Copy-on-write means the
fork is cheap and each child starts from a clean, fully-initialised state.

The protocol (two pipes on fixed descriptors 198/199, matching AFL):

```
   fuzzer (src/executor.c)                target runtime (src/ff_rt.c)
   ----------------------                 ----------------------------
                                          init once, LLVMFuzzerInitialize
                          <--- "hello" ---  (fork server is ready)
   write input to shared memory
   write "go"            ---- 4 bytes --->  read "go"
                                            fork()
                          <--- child pid -- (so the fuzzer can kill a hang)
                                            child: run one input, _exit
                          <-- wait status-- parent: waitpid(child)
   classify status
```

The input is passed through **shared memory** (`memfd_create` +`mmap`, see
`ff_exec_start`), not a pipe or a temp file, so there is no per-run copy or
filesystem round trip. The coverage map lives in the same shared region, so
the fuzzer reads the child's coverage with no system call at all.

### Timeouts and crash detection

The fuzzer `poll()`s the status pipe with the per-input timeout. If the child
does not finish in time, the fuzzer `SIGKILL`s it by the pid the fork server
reported, and still reads the status so the two stay in sync. A crash is
either a deadly signal (the child died on its own) or the special sanitizer
exit code (see below). All of this is in `ff_exec_run`.

### Capturing the report

The child's `stderr` is redirected to an in-memory file (`memfd`) that the
fuzzer rewinds before every run, so after a crash the fuzzer can read exactly
what the sanitizer printed (`ff_exec_read_stderr`) without a temp file.

---

## 4. Sanitizers: why fuzzing needs them

A fuzzer can only find a bug that *does something observable*. A
one-byte-past-the-end read usually returns garbage and the program carries on
- no crash, no signal, nothing to detect. Sanitizers turn these silent bugs
into loud ones.

### AddressSanitizer (ASan)

ASan surrounds every heap/stack/global object with **redzones** - poisoned
bytes - and keeps a **shadow memory** that records, for every 8 bytes of
application memory, how many are addressable. Every load and store is
instrumented to check the shadow first. A read or write that touches a
redzone (a buffer overflow) or freed memory (use-after-free) is reported
immediately, with the exact line and a stack trace, and the process exits.
This is what makes the maze demo's one-byte overflow detectable at all.

The maze harness copies each input into a heap block of its *exact* length
before calling the target (`ff_call_harness` in `ff_rt.c`) precisely so that
ASan's redzone sits one byte past the input - a read of `data[size]` is then
a reported overflow, not a quiet read into a larger buffer.

### UndefinedBehaviorSanitizer (UBSan)

UBSan instruments operations that are undefined in C/C++: signed integer
overflow, shifts past the width of the type, dereferencing misaligned or null
pointers, out-of-bounds array indices with a constant bound, and so on. These
are real bugs (the optimiser is allowed to do anything when they happen) that
usually produce no crash on their own. We run UBSan in `halt_on_error=1` mode
so the first finding exits cleanly.

### Making findings a clean signal

By default a sanitizer prints and the process dies however it dies, which is
awkward to classify. FuzzForge sets, in the target's environment
(`ff_build_env` in `src/executor.c`):

```
ASAN_OPTIONS=exitcode=77:abort_on_error=0:symbolize=0:detect_leaks=0:...
UBSAN_OPTIONS=halt_on_error=1:exitcode=77:...
```

so **every** sanitizer finding exits with code 77 - one value that cleanly
means "bug", distinct from the target choosing to `exit(1)`. `symbolize=0`
keeps the fast fuzzing loop from launching `llvm-symbolizer` on every crash;
symbol names are recovered later, once, for the written-up report
(`ff_exec_replay_symbolized`).

For a target built **without** a sanitizer, the runtime installs its own
signal handler (`ff_deadly_signal`) that prints the faulting pc as
module+offset, so crashes are still classified.

---

## 5. Generating inputs: the mutation engine

All mutators live in `src/mutate.c`. Each one edits a buffer in place and
returns the new length, and the single invariant enforced everywhere is:
**never write at or past `buf[cap]`**. The unit tests check this with guard
bytes and, under `make asan`, with ASan itself.

The operators, smallest change to largest:

- **bit flip / random byte** - the finest edits; find single-bit and
  single-byte conditions.
- **arithmetic** (`arith8/16/32`) - add or subtract a small amount
  (±1..35) to an 8/16/32-bit value, in either byte order. Steps a length or
  counter field over a boundary that a pure random byte would rarely hit.
- **interesting values** - substitute boundary values (0, -1, 127, 128,
  255, 256, `INT_MAX`, ...) where off-by-one and overflow bugs live.
- **block operations** - delete, insert, duplicate, or overwrite a run of
  bytes. These change the input's *length* and *structure*: duplicating a
  record exercises loops; deleting shrinks a crash down to its essence.
- **dictionary tokens** - insert or overwrite with a whole token (e.g.
  `INPUT`, `FSEL`, `MAZE`). See §7.
- **splice** - cut two corpus entries and join a prefix of one to a suffix
  of another (`ff_mutate_splice`). Recombining two inputs that each reached
  different code can reach both.

### Havoc

Single mutations find shallow bugs; many real bugs need two independent
changes at once. **Havoc** (`ff_mutate_havoc`) stacks a random number of
operators - a power of two from 2 up to 64 - in one go. Most rounds are
shallow (small, structure-preserving edits); some are heavy. This is the
workhorse once an entry has been through the deterministic stage.

### The deterministic stage

Havoc, being chaotic, is bad at single-byte gates: a one-byte "version == 2"
check or a header checksum is far more reliably satisfied by trying each
byte's values one at a time than by hoping a chaotic round lands exactly that
byte and nothing else. So a brand-new corpus entry first gets AFL's
**deterministic stage** (`ff_deterministic` in `src/fuzzer.c`): walk every
bit, add/subtract small amounts to every byte, and drop interesting values
in - each as a single reversible edit. This is what lets FuzzForge climb the
maze's magic/version/checksum staircase in seconds. Entries above a size cap
skip it (the pass is O(length) runs); havoc covers those.

### Reproducibility

Every random choice comes from **one** seeded generator (xoshiro256** in
`src/rng.c`). Same `-seed` and same budget means the same sequence of
mutations, which is what makes a reported crash reproducible and lets the
end-to-end test assert an exact outcome. `ff_rng_below` uses rejection
sampling so the range is unbiased, not `% n` which skews toward small values.

---

## 6. The corpus and scheduling

The corpus (`src/corpus.c`) is the set of inputs worth keeping, each tagged
with the exact map slots (edges) it covers. The scheduler decides which one
to mutate next, and good scheduling is a large part of why one fuzzer
out-performs another on the same budget.

FuzzForge combines three ideas:

- **Favored set** (AFL's "top rated" / `cull_queue`): for every edge, the
  *cheapest* entry that covers it (smallest length x run time) is that edge's
  champion. A greedy pass picks a minimal set of champions that together
  still cover every edge seen so far. Fuzzing those first spends time on
  small, fast inputs without losing any reach. Non-favored entries are still
  chosen occasionally (~10%).
- **Rarity** (in the spirit of libFuzzer's "entropic" schedule): an edge
  covered by only one or two entries is the frontier of exploration. An
  entry's weight sums `1 / (entries covering the edge)` over its edges, so
  inputs that reach rare code are mutated more.
- **Freshness**: never-fuzzed entries get a bonus and the weight decays as an
  entry is fuzzed repeatedly, so effort spreads out instead of hammering one
  input forever.

Selection is a single weighted draw over the prefix sums of the weights
(`ff_corpus_select`), found by binary search. The corpus is persisted to
`OUT/queue/` as it grows, so a run can be inspected or resumed.

---

## 7. Dictionaries and the auto-dictionary

A parser that only accepts whole keywords (`INPUT`, `NAND`, `FSEL`) is nearly
opaque to bit flips: random mutation essentially never spells out a keyword.
A **dictionary** (`src/dict.c`) is a list of such tokens; the mutator inserts
and overwrites with whole tokens, so a keyword appears in one step.

Tokens come from two places:

- a **user file** (`-dict`), in the AFL/libFuzzer format (`kw="INPUT"`,
  `"\x46\x53\x45\x4c"`);
- the **target itself** (the "auto-dictionary"). When the target is built
  with `trace-cmp`, the compiler also calls hooks before comparisons
  (`__sanitizer_cov_trace_const_cmp*`, `__sanitizer_cov_trace_switch`) and
  the sanitizer's `memcmp`/`strcmp` interceptors call
  `__sanitizer_weak_hook_memcmp`. The runtime records the constants it sees
  into a table in shared memory (`src/ff_rt.c`), and the fuzzer harvests them
  into a dictionary (`ff_harvest_tokens`). So a magic number the program
  compares against is learned automatically and fed back into inputs.

This is a *lightweight* form of input-to-state. The stronger version
("cmplog"/RedQueen - locating where a value sits in the input and patching
it) is on the roadmap; FuzzForge records the constants but does not yet
patch them positionally, which is exactly why a full checksum or a
cryptographic MAC (FirmSeal's HMAC tag) is not bypassable by it.

---

## 8. Crash triage: which bug is this?

A fuzzer hits the same bug through thousands of different inputs. Saving all
of them buries the few distinct bugs, so crashes are grouped by a
**signature** computed from the sanitizer report (`src/triage.c`):

```
hash( tool, error kind, access type (READ/WRITE),
      UBSan source location, top 3 non-system stack frames )
```

Addresses, pids, thread ids and sizes are deliberately left out: they change
from run to run while the bug is the same. Stack frames are function names
when the report is symbolized, or module+offset when it is not (an offset
inside a module is stable across runs even with ASLR). Library/runtime frames
(`libc`, `__asan_`, ...) are skipped so the signature points at the target's
own code. The parser is line-based and forgiving because sanitizer output
varies slightly between versions.

Each unique signature is saved once, with its reproducer and the full report,
under `OUT/crashes/`.

---

## 9. Minimisation: cmin and tmin

- **`cmin`** (corpus minimisation, `ff_cmin_run`): from a large corpus, keep
  the smallest set of files that together still cover every edge the whole
  set covered - a greedy set cover, smallest files first. A collected corpus
  is full of inputs covering the same code; a minimised one fuzzes just as
  deep but faster.

- **`tmin`** (test-case minimisation, `ff_tmin_run`): shrink one crashing
  input while it still triggers the *same* crash (same triage signature). It
  repeatedly deletes chunks (large first, then smaller - a ddmin-style pass)
  and normalises bytes toward `0`, re-checking the signature each time. A 50 KB
  blob that crashes becomes the handful of bytes that actually matter - which
  is what makes a bug report readable. In the maze demo tmin reduces the crash
  to 9 bytes.

---

## 10. Code walk-through, file by file

| file | what it is |
|------|------------|
| `src/ff_protocol.h` | the shared-memory layout and fork-server constants: the contract between fuzzer and target. |
| `src/ff_rt.c` | the **runtime** linked into every target: the coverage callbacks, the comparison hooks, the fork server, `main`, and a standalone replay mode. Built without coverage instrumentation (it must not instrument itself) and with `-fno-builtin`. |
| `src/executor.c/.h` | the fuzzer side of the fork server: shared memory, pipes, environment, timeouts, stderr capture, status classification, symbolized replay. |
| `src/coverage.c/.h` | bucketing and the virgin-map novelty test; the per-run hot path. |
| `src/mutate.c/.h` | every mutation operator, havoc, and splice, with the no-overflow invariant. |
| `src/corpus.c/.h` | corpus storage, the favored set, rarity, and weighted selection. |
| `src/dict.c/.h` | user and auto dictionaries and the AFL/libFuzzer dictionary-file parser. |
| `src/triage.c/.h` | the sanitizer-report parser and the crash-deduplication hash. |
| `src/fuzzer.c/.h` | the main loop: seed, select, deterministic-then-havoc, run, keep, report. Owns the virgin map, corpus, crashes and timeline. |
| `src/baseline.c/.h` | the dumb random fuzzer: same executor, mutators and triage, but no coverage feedback - the honest control. |
| `src/minimize.c/.h` | `cmin` and `tmin`. |
| `src/report.c` | the `--json` stats file and the self-contained HTML report with the inline-SVG coverage-over-time plot. |
| `src/ui.c/.h` | the one-line live status and the final summary. |
| `src/rng.c/.h` | the seeded xoshiro256** generator. |
| `src/util.c/.h` | errors, checked allocation, files, hashing, the string buffer. |
| `src/main.c` | the command-line tool (`fuzz`, `baseline`, `cmin`, `tmin`). |
| `targets/maze.c` | the deliberately-buggy demo target. |
| `harnesses/*` | `LLVMFuzzerTestOneInput` entry points for the real portfolio parsers. |
| `tests/*` | the unit tests and the end-to-end test. |

---

## 11. Ten interview questions, with answers

**Q1. What does "coverage-guided" actually mean, in one sentence?**
Keep any input that makes the program reach a control-flow edge no earlier
input reached, and mutate the inputs you kept; this turns a flat random
search into a guided climb through the program's branches.

**Q2. What is an "edge" and how do you know one was hit without modifying the
target's source?**
An edge is a transition between basic blocks in the control-flow graph.
`clang -fsanitize-coverage=trace-pc-guard` makes the compiler insert a call to
a callback we supply at each edge; we don't touch the source, the compiler
instruments it for us. Our callback bumps a counter in a shared map.

**Q3. Why bucket hit counts instead of using them exactly, or just a yes/no
bit?**
A single bit loses loop behaviour (1 iteration vs 1000 can be very
different). Exact counts are too sensitive - 1000 vs 1001 iterations is not
new behaviour and would flood the corpus with duplicates. Power-of-two
buckets keep the meaningful differences (1 vs 2 vs 4-7 ...) and drop the
noise, and being one bit each they make the novelty check a bitwise AND.

**Q4. Why a fork server? What exactly does it save?**
It pays the process start-up cost - `execve`, dynamic linking, C++ and
sanitizer runtime init, and `LLVMFuzzerInitialize` - **once**, then forks a
fresh, already-initialised child per test case. For a small parser that
setup can be most of the per-run time, so this is often a 10x+ throughput
win. Copy-on-write makes each fork cheap and each child starts clean.

**Q5. Why do you need ASan to fuzz? Isn't a crash a crash?**
Most memory-safety bugs don't crash on their own - a one-byte over-read just
returns adjacent memory. ASan adds redzones and shadow memory so that
*touching* out-of-bounds or freed memory is detected the instant it happens,
turning silent corruption into a clean, located report. Without it the
fuzzer would walk past most of the bugs it triggers.

**Q6. How do you tell two crashes apart, and why not just hash the input or
the whole stack?**
Hashing the input is useless - thousands of different inputs hit one bug.
Hashing the whole report is too strict - addresses, pids and sizes vary per
run, so the same bug would look like thousands. I hash the stable essence:
tool, error kind, access type, UBSan location, and the top few *non-library*
stack frames. That collapses one bug to one signature across runs.

**Q7. Your mutator can grow inputs. How do you guarantee it never writes out
of bounds?**
Every operator takes a capacity and is written so a position for an N-byte
write is drawn from `[0, len-N]`, and any growth is clamped to `cap - len`.
There is a unit test that runs every operator and havoc 20,000 times against
a buffer with guard bytes just past the capacity and asserts the guards are
never touched; `make asan` runs the same test under AddressSanitizer.

**Q8. What's the difference between the deterministic stage and havoc, and
why have both?**
The deterministic stage makes single, systematic, reversible edits (walk each
bit, each byte's arithmetic and interesting values). It reliably cracks
one-byte gates like `version == 2` or a header checksum, which chaotic havoc
tends to smash. Havoc stacks many random edits at once and finds bugs that
need several independent changes together. New entries get the deterministic
pass first, then havoc.

**Q9. Why can your fuzzer find the maze bug but not forge FirmSeal's HMAC
tag? Isn't a checksum just another gate?**
A header checksum over a few fixed bytes becomes a constant once those bytes
are right, so a single byte of the input has to match it - the coverage
staircase handles that. An HMAC tag depends on the whole message through a
cryptographic hash: there is no partial-credit signal (getting one byte of
the tag "more right" changes no branch), and you can't compute the right tag
without the key. That needs input-to-state techniques, and even those can't
beat a real MAC - which is the point of a MAC. So FuzzForge explores
FirmSeal's parser thoroughly but is correctly stopped at the tag.

**Q10. Your baseline is a "dumb" fuzzer. What makes the comparison fair, and
what does it prove?**
The baseline shares FuzzForge's executor, mutation engine, seeds and crash
triage - the *only* thing removed is the coverage-guided corpus: it mutates
the seeds and keeps nothing. So any difference in results is attributable to
coverage guidance alone, not to a faster executor or better mutators. When
FuzzForge finds the maze bug in seconds and the baseline never does in the
same budget, that gap *is* the value of coverage feedback.
