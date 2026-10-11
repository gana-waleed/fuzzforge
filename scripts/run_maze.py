#!/usr/bin/env python3
"""run_maze.py - the headline demo: FuzzForge vs a dumb random baseline
(and vs libFuzzer) on the maze target.

It runs each fuzzer several times with different seeds for a fixed budget
and reports, with real numbers, how often and how fast each one reaches the
hidden stack-buffer-overflow. Results are written to examples/maze_result.md
and printed. Nothing here is hard-coded: every number comes from a run.

Usage: python3 scripts/run_maze.py [--secs N] [--trials K]
Run `make harnesses` (or at least `make maze`) first.
"""
import argparse
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
FF = BUILD / "fuzzforge"
MAZE_FF = BUILD / "maze_ff"
MAZE_LF = BUILD / "maze_lf"


def seed_dir(tmp):
    """Two generic seeds: a magic-but-invalid header and some plain text.
    Neither passes the maze's checks, so the fuzzer must climb them."""
    d = pathlib.Path(tmp) / "seeds"
    d.mkdir()
    (d / "magic_note").write_bytes(b"MAZE\x02\x00\x00\x00\x00")
    (d / "text").write_bytes(b"hello fuzzing world")
    return d


def run_fuzzforge(mode, seeds, out, secs, seed):
    """mode is 'fuzz' or 'baseline'. Returns (found, time_ms, execs)."""
    out.mkdir(parents=True, exist_ok=True)
    cmd = [str(FF), mode, "-i", str(seeds), "-o", str(out), "-seed", str(seed),
           "-max-time", str(secs), "-quiet", "-json", "--", str(MAZE_FF)]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    stats = json.loads((out / "stats.json").read_text())
    found = stats["unique_crashes"] > 0
    t_ms = stats["crashes"][0]["first_found_ms"] if found else None
    return found, t_ms, stats["execs"]


def run_libfuzzer(seeds, out, secs, seed):
    """Run the libFuzzer build of the same target. Returns (found, time_s, execs)."""
    out.mkdir(parents=True, exist_ok=True)
    corpus = out / "corpus"
    corpus.mkdir(exist_ok=True)
    for f in seeds.iterdir():
        shutil.copy(f, corpus / f.name)
    artifact = out / "artifact-"
    start = time.time()
    proc = subprocess.run(
        [str(MAZE_LF), str(corpus), f"-max_total_time={secs}", f"-seed={seed}",
         f"-artifact_prefix={artifact}", "-print_final_stats=1"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    elapsed = time.time() - start
    log = proc.stderr.decode(errors="replace")
    # libFuzzer exits non-zero and writes a crash- artifact when it finds a bug.
    found = any(p.name.startswith("artifact-crash") or p.name.startswith("crash-")
                for p in out.iterdir())
    execs = 0
    for line in log.splitlines():
        # The line is "stat::number_of_executed_units: 123": the name itself
        # contains "::", so the value is whatever follows the LAST colon.
        if "stat::number_of_executed_units:" in line:
            execs = int(line.rsplit(":", 1)[1])
    return found, elapsed if found else None, execs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=int, default=120, help="budget per trial per tool")
    ap.add_argument("--trials", type=int, default=3, help="number of seeds/trials")
    args = ap.parse_args()

    for binary in (FF, MAZE_FF, MAZE_LF):
        if not binary.exists():
            sys.exit(f"missing {binary}; run `make harnesses` first")

    print(f"maze demo: {args.trials} trials x {args.secs}s per tool "
          f"(machine: shared cloud VM)\n")
    results = {"fuzzforge": [], "baseline": [], "libfuzzer": []}
    with tempfile.TemporaryDirectory() as tmp:
        seeds = seed_dir(tmp)
        for trial in range(1, args.trials + 1):
            seed = trial
            print(f"-- trial {trial} (seed {seed}) --")
            f, t, e = run_fuzzforge("fuzz", seeds, pathlib.Path(tmp) / f"ff{trial}", args.secs, seed)
            results["fuzzforge"].append((f, t, e))
            print(f"   FuzzForge : {'FOUND at %d ms' % t if f else 'not found'} ({e} execs)")
            f, t, e = run_fuzzforge("baseline", seeds, pathlib.Path(tmp) / f"bl{trial}", args.secs, seed)
            results["baseline"].append((f, t and t, e))
            print(f"   baseline  : {'FOUND at %d ms' % t if f else 'not found'} ({e} execs)")
            f, t, e = run_libfuzzer(seeds, pathlib.Path(tmp) / f"lf{trial}", args.secs, seed)
            # libFuzzer's time is wall-clock seconds; keep every tool in ms.
            t = t * 1000 if f else None
            results["libfuzzer"].append((f, t, e))
            print(f"   libFuzzer : {'FOUND at %d ms' % t if f else 'not found'} ({e} execs)")

    def summarize(name, rows, unit):
        hits = [r for r in rows if r[0]]
        if hits:
            times = [r[1] for r in hits]
            avg = sum(times) / len(times)
            return f"{len(hits)}/{len(rows)} found, mean time-to-crash {avg:.0f} {unit}"
        return f"0/{len(rows)} found"

    md = []
    md.append("# Maze: coverage-guided vs blind\n")
    md.append(f"Target: `targets/maze.c` (a stack-buffer-overflow behind a magic "
              f"header, a length field and a header checksum).\n")
    md.append(f"Budget: {args.trials} trials x {args.secs}s each, shared cloud VM. "
              f"Generated by `scripts/run_maze.py`; numbers are from this run.\n")
    md.append("| fuzzer | result |")
    md.append("|--------|--------|")
    md.append(f"| **FuzzForge** (coverage-guided) | {summarize('ff', results['fuzzforge'], 'ms')} |")
    md.append(f"| dumb random baseline | {summarize('bl', results['baseline'], 'ms')} |")
    md.append(f"| libFuzzer (same harness) | {summarize('lf', results['libfuzzer'], 'ms')} |")
    md.append("")
    out = ROOT / "examples" / "maze_result.md"
    out.write_text("\n".join(md) + "\n")
    print("\n" + "\n".join(md))
    print(f"wrote {out}")


if __name__ == "__main__":
    main()
