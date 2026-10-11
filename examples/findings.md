# Findings: fuzzing the other projects' parsers

Campaign run on 2026-10-11 with `make campaign` (`scripts/run_campaign.py`, 600 s per
tool per target, seed 1, one core each, shared cloud VM). The raw numbers are in
[`campaign/campaign.md`](campaign/campaign.md) and the per-run JSON files next to it.

## Result: no crashes, from either fuzzer

| Target | Code under test | FuzzForge | libFuzzer |
|---|---|---|---|
| TrojanScope | `.bench` netlist parser (`bench_parser.cpp`, `netlist.cpp`) | 151,036 runs, 0 crashes, 0 timeouts | 4,696,641 runs, 0 crashes |
| NetGuard | flow and ARP CSV readers (`csv_parser.cpp`) | 187,321 runs, 0 crashes, 0 timeouts | 265,338 runs, 0 crashes |
| FirmSeal | image header parser and verifier (`image.c` + HMAC-SHA256) | 260,960 runs, 0 crashes, 0 timeouts | 126,704,381 runs, 0 crashes |

Every run had AddressSanitizer and UndefinedBehaviorSanitizer enabled, so an
out-of-bounds read or write, a use-after-free, a signed overflow or a misaligned
access would have been reported as a crash. None was. Two independent fuzzers,
about 132 million executions in total, found nothing in these three parsers.

That is a real result, not a failure of the fuzzer: the same FuzzForge build finds
the planted stack-buffer-overflow in `targets/maze.c` (see the maze demo in the
README and the end-to-end test in `make test`), so it does detect this class of
bug when the bug is there. These parsers were written defensively (every length
checked against its buffer, no recursion, overflow-safe size checks), and the
campaign is evidence that this held up under hostile input.

## What the campaign does not prove

- **Ten minutes is short.** Real fuzzing campaigns run for days. FuzzForge stopped
  finding new coverage after 243 s (TrojanScope), 137 s (NetGuard) and 99 s
  (FirmSeal), which suggests it reached what its mutators can reach, but a longer
  run or better seeds could still go further.
- **FirmSeal's HMAC is a wall, on purpose.** Code after a successful tag check is
  unreachable without the key, so the fuzzers test the header parser, the length
  checks and the constant-time compare, not the post-verification path. This is
  the correct behaviour of a MAC, and it is listed in the README's limitations.
- **Only the parsers were fuzzed**, not the detectors and analysis code that run on
  parsed data.

## Throughput, honestly

FuzzForge ran at 252-435 executions per second; libFuzzer ran at 441 to 210,822.
The gap is the design, not a bug: FuzzForge forks a fresh, ASan-instrumented
process for every input (isolation and simple crash handling), while libFuzzer
calls the target in the same process millions of times. On NetGuard both tools
were slow, most likely because the seeds are whole CSV files of 21 KB and 257 KB, so every run
parses a large file. A persistent in-process mode is on FuzzForge's roadmap.

## Crash reproducers

None to commit. If a future campaign finds one, `scripts/run_campaign.py` copies it
to `campaign/<target>/<tool>-crashes/`.
