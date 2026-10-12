# FuzzForge

[![CI](https://github.com/gana-waleed/fuzzforge/actions/workflows/ci.yml/badge.svg)](https://github.com/gana-waleed/fuzzforge/actions/workflows/ci.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-063a78) [![Portfolio](https://img.shields.io/badge/portfolio-gana--waleed.vercel.app-0c4486)](https://gana-waleed.vercel.app) [![More projects](https://img.shields.io/badge/more%20projects-%40gana--waleed-04305f)](https://github.com/gana-waleed)

> Builds against [TrojanScope](https://github.com/gana-waleed/trojanscope), [NetGuard](https://github.com/gana-waleed/netguard), [FirmSeal](https://github.com/gana-waleed/firmseal), another of my projects: clone them next to this repository (the Makefile looks in `../`).

**A coverage-guided fuzzer written from scratch in C, then pointed at the
other projects in this portfolio to find their bugs before anyone else
does.** It implements the machinery behind AFL/libFuzzer - compiler
instrumentation into a shared coverage map, a fork server, a mutation engine,
a corpus scheduler, crash triage and minimisation - as small, commented,
interview-explainable C.

This is the software-security part of my portfolio, *cybersecurity + embedded
systems: securing systems from the transistor to the browser*. Fuzzing is a
defensive activity: you fuzz **your own** code to find the memory-safety and
undefined-behaviour bugs an attacker would otherwise find first.

Author: **Gana Waleed** (Computer Engineering, Egyptian Chinese University,
class of 2027). MIT licensed.

> Status: works on Linux / x86-64 with clang 18. Single core, no snapshotting,
> no grammar-aware mutation, simpler scheduling than AFL++/libFuzzer. See
> [Honest limitations](#honest-limitations).

---

## The pitch

Unit tests check the cases you thought of. **Fuzzing finds the cases you
didn't** - the malformed header, the length field that lies, the input that
is one byte too short - by generating millions of inputs and keeping the ones
that reach new code. It is how real memory-safety bugs are found in parsers,
and parsers are exactly what this portfolio is full of: a netlist reader, a
CSV flow reader, a firmware-image verifier.

FuzzForge is a from-scratch implementation of a modern coverage-guided
fuzzer. It is **harness-compatible with libFuzzer** - the same
`int LLVMFuzzerTestOneInput(const uint8_t *, size_t)` builds for both - so its
results can be checked directly against libFuzzer on the same targets.

## Why coverage-guided fuzzing finds what unit tests miss

A blind random fuzzer almost never gets past the first check in a parser: a
magic number, a version byte, a length field. The same shallow "rejected"
code runs every time. A coverage-guided fuzzer instead **keeps any input that
reaches a new branch** and mutates it, so it discovers the format one decision
at a time - first byte of the magic, then the second, then the version, then
a valid length - climbing into the deep code where the interesting bugs live.
The [maze demo](#demo-1-the-maze-coverage-guided-vs-blind) shows this gap with
real numbers: FuzzForge reaches a bug in seconds that a blind fuzzer never
reaches at all.

## Architecture

```
                          ┌──────────────────────────────────────────┐
     target source        │  target built with clang:                │
     + LLVMFuzzerTestOneInput ─fsanitize-coverage=trace-pc-guard,trace-cmp
            │             │  ─fsanitize=address,undefined  + ff_rt.o  │
            └── compiled ─►                                           │
                          └───────────────┬──────────────────────────┘
                                          │ edge hit -> ++map[guard]
                                          ▼
   ┌───────────┐   input   ┌─────────────────────────┐  edges   ┌──────────────┐
   │  mutator  │──────────►│  shared memory           │─────────►│  coverage    │
   │ (havoc,   │           │  - 64 KiB coverage map   │          │  classify +  │
   │  dict,    │◄──keep────│  - test input            │          │  novelty vs  │
   │  splice)  │  if new   │  - cmp tokens (auto-dict)│          │  virgin map  │
   └─────▲─────┘           └────────────┬────────────┘          └──────┬───────┘
         │                              │ "go" / status                │
         │ pick (favored + rare)        ▼ (pipes fd 198/199)           │ new edge?
   ┌─────┴───────┐              ┌───────────────┐                      │
   │   corpus    │◄─────────────│  fork server  │  fork a fresh child  │
   │ + scheduler │   add entry  │  (src/ff_rt.c)│  per test case       │
   └─────────────┘              └───────┬───────┘                      │
         ▲                              │ crash / timeout              │
         └──────────────────────────────┴──────────► triage (dedupe) ──┘
                                                      -> crashes/ + report
```

Instrumentation writes edge hits into a shared map; the fork server runs one
input per fork; the coverage step decides if the input reached something new;
if so it joins the corpus; the scheduler picks the next input to mutate;
crashes are deduplicated by a signature from the sanitizer report. The long
version is in [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md).

## Build and run

```sh
make                 # build build/fuzzforge and the runtime object
make test            # unit tests + the end-to-end maze test (what CI runs)
make harnesses       # build every fuzz target for FuzzForge and libFuzzer
```

Fuzz any target that exposes `LLVMFuzzerTestOneInput`:

```sh
# build the target with the runtime + instrumentation (see the Makefile)
clang -fsanitize-coverage=trace-pc-guard,trace-cmp -fsanitize=address,undefined \
      your_harness.c your_code.c build/ff_rt.o -o build/your_ff

./build/fuzzforge fuzz -i seeds/ -o out/ -dict your.dict -seed 1 \
      -max-time 600 -json -html -- ./build/your_ff
```

Live status, then a summary:

```
[1m23s] execs=482913 (5810/s) edges=1204 corpus=318 crashes=1 last-path=6.1s ago
```

Reproduce a crash by running the target binary directly on the saved file
(the runtime replays files when not under the fuzzer):

```sh
./build/your_ff out/crashes/crash-<hash>
```

Other sub-commands: `baseline` (the dumb control fuzzer), `cmin` (corpus
minimisation), `tmin` (crash minimisation). `fuzzforge --help` lists all
options. `out/report.html` is a self-contained light/dark report with an
inline-SVG plot of edges covered over time.

## How to fuzz your own code with it

1. Write a harness - one function that turns bytes into a call into your code:
   ```c
   int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
       my_parser(data, size);   // the code under test
       return 0;
   }
   ```
2. Build it with the instrumentation flags and `build/ff_rt.o` (or, for
   comparison, with `-fsanitize=fuzzer` for a libFuzzer binary - the same
   harness works for both).
3. Collect a few valid inputs as seeds and, if your format has keywords or
   magic numbers, list them in a `-dict` file.
4. `fuzzforge fuzz -i seeds -o out -- ./target`, leave it running, and check
   `out/crashes/`.

The harnesses in [`harnesses/`](harnesses/) are worked examples against real
C and C++ parsers.

## Results

All numbers below are from real runs on a **shared cloud VM** (single core,
other jobs running, so absolute execs/s are noisy and will differ on your
machine). They are regenerated by `make maze` and `make campaign`, which write
to `examples/`. Nothing here is hand-edited.

### Demo 1: the maze (coverage-guided vs blind)

`targets/maze.c` is a small parser with a stack-buffer-overflow hidden behind
a magic header (`MAZE`), a version byte, a header checksum and a record-type
dispatch - the kind of staircase blind testing never climbs. Same seeds, same
mutation engine, same budget; the only difference is coverage feedback.

<!-- MAZE_RESULT -->
Real run on 2026-10-11: 3 trials (seeds 1-3), 120 s budget per tool per trial
([`examples/maze_result.md`](examples/maze_result.md)).

| fuzzer | found the bug | time to crash (per trial) |
|--------|---------------|---------------------------|
| **FuzzForge** (coverage-guided) | **3 / 3** | 17.3 s, 8.7 s, 19.8 s (mean 15.3 s) |
| blind baseline (same engine, no coverage) | 0 / 3 | never, in about 52,000 runs per trial |
| libFuzzer (same harness, for reference) | 3 / 3 | 0.42 s, 0.29 s, 0.13 s |

The baseline ran as many inputs as FuzzForge and never got past the header
checks. libFuzzer gets there faster because it runs the target in-process,
so it tries far more inputs per second, and it writes the values the target
compares against straight into its mutations, which FuzzForge only partly does
through its auto-dictionary (see the limitations).

The baseline shares FuzzForge's executor, mutators and triage - **only** the
coverage-guided corpus is removed - so the gap is exactly the value of
coverage guidance.

### Demo 2: campaign vs libFuzzer on the real parsers

Each portfolio parser was fuzzed with FuzzForge and with libFuzzer for the
same budget. The two tools measure coverage differently (FuzzForge: edge
guards; libFuzzer: inline 8-bit counters), so coverage is each tool's own
metric - compare **execs/s and crashes** across tools, coverage only within a
tool.

<!-- CAMPAIGN_RESULT -->
Real run on 2026-10-11: 600 s per tool per target, seed 1, one core each
([`examples/campaign/campaign.md`](examples/campaign/campaign.md), per-run JSON
next to it).

| target | tool | execs | execs/s | coverage (own metric) | unique crashes |
|--------|------|------:|--------:|----------|---------------:|
| TrojanScope `.bench` parser | FuzzForge | 151,036 | 252 | 837 of 2,168 edges | 0 |
| | libFuzzer | 4,696,641 | 7,814 | 1,160 counters | 0 |
| NetGuard CSV readers | FuzzForge | 187,321 | 312 | 288 of 696 edges | 0 |
| | libFuzzer | 265,338 | 441 | 410 counters | 0 |
| FirmSeal image verifier | FuzzForge | 260,960 | 435 | 184 of 467 edges | 0 |
| | libFuzzer | 126,704,381 | 210,822 | 207 counters | 0 |

libFuzzer is much faster per input, and that is expected: FuzzForge forks a
fresh ASan-instrumented process for every test case, while libFuzzer calls the
target in-process. FuzzForge stopped finding new edges after 243 s, 137 s and
99 s respectively, so the longer budget mostly re-confirmed what it had already
reached.

### Bugs found in the other projects

<!-- FINDINGS_SUMMARY -->
**No crashes.** About 132 million executions across both fuzzers, all under
AddressSanitizer and UBSan, found no memory-safety or undefined-behaviour bug in
the TrojanScope, NetGuard or FirmSeal parsers. The same build finds the planted
overflow in the maze, so the detector works; the parsers held up. What ten
minutes cannot prove, and why FirmSeal's HMAC is a deliberate wall, is in
[`examples/findings.md`](examples/findings.md).

## Design decisions

- **64 KiB coverage map, AFL-style hit-count buckets.** Big enough to avoid
  most edge collisions, small enough to scan from cache after every run.
- **Fork server over shared memory**, inputs and coverage passed without a
  syscall or temp file - the throughput win that makes millions of runs
  practical.
- **Deterministic stage before havoc.** Single systematic edits crack
  one-byte gates (version bytes, header checksums) that chaotic havoc smashes;
  havoc then finds bugs needing several changes at once.
- **One seeded PRNG** (xoshiro256**) drives every choice, so runs are
  reproducible and crashes replay.
- **Crash dedup by sanitizer-report signature**, not by input - thousands of
  inputs hit one bug, and the report's stable essence (kind + top non-library
  frames) identifies it across runs.
- **libFuzzer-compatible harness API**, so every result can be checked against
  a mature tool on the identical target.

## Honest limitations

- **Single core.** No parallel instances or shared corpus (AFL's `-M/-S`).
  Roadmap.
- **No input-to-state / cmplog.** FuzzForge records comparison constants into
  an auto-dictionary but does not yet patch them positionally, so a full
  per-byte checksum or a cryptographic MAC (FirmSeal's HMAC tag) is a wall it
  cannot climb - correctly, in the MAC's case. Roadmap: cmplog/RedQueen.
- **No grammar-aware mutation.** Great for binary and line formats; a
  structured text grammar (full JSON, a language) would benefit from a grammar
  mutator. Roadmap.
- **No snapshotting / persistent mode.** One fork per test case; fast, but a
  persistent in-process mode would be faster still for tiny targets.
- **Simpler scheduling than AFL++/libFuzzer.** Favored-set + rarity +
  freshness, but not their full power schedules or energy assignment.
- **Linux / x86-64 only.** The fork server uses `memfd_create`, `pipe2` and
  `/proc`-style assumptions; the signal-handler PC read is x86-64.

## Roadmap

- Parallel instances with a shared corpus directory.
- cmplog / RedQueen-style input-to-state (locate a compared value in the input
  and patch it) - the big one for checksums and magic values.
- Grammar-aware mutators for structured text formats.
- Persistent (in-process) mode for very small targets.

## Repository layout

```
src/         the fuzzer and the target runtime (ff_rt.c)
targets/     the deliberately buggy maze demo target
harnesses/   LLVMFuzzerTestOneInput entry points for the real parsers
seeds/       seed corpora (committed)
dicts/       token dictionaries (committed)
tests/       unit tests + the end-to-end test (make test)
scripts/     run_maze.py, run_campaign.py (regenerate the results)
examples/    results, findings.md, and committed crash reproducers
docs/        HOW-IT-WORKS.md
```

See [`docs/HOW-IT-WORKS.md`](docs/HOW-IT-WORKS.md) for the full walk-through
and ten interview questions with answers.
