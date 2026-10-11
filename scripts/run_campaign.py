#!/usr/bin/env python3
"""run_campaign.py - fuzz each real portfolio parser with FuzzForge and with
libFuzzer for a fixed budget, and record real measurements: executions,
execs/s, coverage reached and unique crashes.

The two tools instrument coverage differently (FuzzForge: edge guards via
-fsanitize-coverage=trace-pc-guard; libFuzzer: inline 8-bit counters), so
their coverage COUNTS are not directly comparable and are reported side by
side as each tool's own metric. Execs/s and crashes are comparable.

Working directories (queues, corpora, logs) go to build/campaign/, which is
git-ignored. examples/campaign/ receives only what is worth committing: the
summary table (campaign.md), per-target stats, and a copy of any unique
crash. Every number is from the run; nothing is fabricated.

Usage: python3 scripts/run_campaign.py [--secs N] [--targets a,b,c]
Run `make harnesses` first.
"""
import argparse
import json
import pathlib
import re
import shutil
import subprocess
import sys
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
FF = BUILD / "fuzzforge"
WORK = BUILD / "campaign"
OUT = ROOT / "examples" / "campaign"

# target name -> (seed dir, dict, per-input timeout ms)
TARGETS = {
    "trojanscope": ("seeds/trojanscope", "dicts/bench.dict", 2000),
    "netguard":    ("seeds/netguard",    "dicts/netguard.dict", 2000),
    "firmseal":    ("seeds/firmseal",    "dicts/firmseal.dict", 1000),
}


def run_fuzzforge(name, seeds, dct, timeout_ms, secs):
    out = WORK / name / "fuzzforge"
    if out.exists():
        shutil.rmtree(out)  # start every campaign from the seeds, not a previous queue
    out.mkdir(parents=True)
    cmd = [str(FF), "fuzz", "-i", str(ROOT / seeds), "-o", str(out),
           "-dict", str(ROOT / dct), "-seed", "1", "-max-time", str(secs),
           "-timeout", str(timeout_ms), "-json", "-quiet", "--", str(BUILD / f"{name}_ff")]
    subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
    stats = json.loads((out / "stats.json").read_text())
    return stats


def run_libfuzzer(name, seeds, dct, timeout_ms, secs):
    out = WORK / name / "libfuzzer"
    if out.exists():
        shutil.rmtree(out)
    out.mkdir(parents=True)
    corpus = out / "corpus"
    corpus.mkdir(exist_ok=True)
    for f in (ROOT / seeds).iterdir():
        shutil.copy(f, corpus / f.name)
    artifact = out / "crash-"
    cmd = [str(BUILD / f"{name}_lf"), str(corpus), f"-dict={ROOT / dct}",
           f"-max_total_time={secs}", "-seed=1",
           f"-timeout={max(1, timeout_ms // 1000)}",
           f"-artifact_prefix={artifact}", "-print_final_stats=1"]
    start = time.time()
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False)
    elapsed = time.time() - start
    log = proc.stderr.decode(errors="replace")
    (out / "libfuzzer.log").write_text(log)

    execs, cov, exec_s = 0, 0, 0.0
    for line in log.splitlines():
        # Final stats look like "stat::number_of_executed_units: 123", so the
        # value is whatever follows the LAST colon (the name itself has "::").
        if "stat::number_of_executed_units:" in line:
            execs = int(line.rsplit(":", 1)[1])
        elif "stat::average_exec_per_sec:" in line:
            exec_s = float(line.rsplit(":", 1)[1])
        m = re.search(r"cov:\s*(\d+)", line)
        if m:
            cov = int(m.group(1))
    crashes = sorted(p for p in out.iterdir() if p.name.startswith("crash-"))
    return {"execs": execs, "execs_per_sec": exec_s, "cov": cov,
            "crashes": len(crashes), "elapsed": elapsed, "crash_files": [p.name for p in crashes]}


def save_results(name, ff, lf):
    """Copy the parts worth committing from build/campaign/ into examples/."""
    dest = OUT / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    (dest / "fuzzforge-stats.json").write_text(json.dumps(ff, indent=2) + "\n")
    (dest / "libfuzzer-stats.json").write_text(json.dumps(lf, indent=2) + "\n")
    for tool in ("fuzzforge", "libfuzzer"):
        src = WORK / name / tool
        crashes = [p for p in src.rglob("*") if p.is_file() and
                   (p.parent.name == "crashes" or p.name.startswith("crash-"))]
        for p in crashes:
            (dest / f"{tool}-crashes").mkdir(exist_ok=True)
            shutil.copy(p, dest / f"{tool}-crashes" / p.name)


def load_average():
    try:
        return pathlib.Path("/proc/loadavg").read_text().split()[:3]
    except OSError:
        return ["?", "?", "?"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--secs", type=int, default=600, help="budget per tool per target")
    ap.add_argument("--targets", default=",".join(TARGETS), help="comma list")
    args = ap.parse_args()

    if not FF.exists():
        sys.exit("missing build/fuzzforge; run `make harnesses` first")
    OUT.mkdir(parents=True, exist_ok=True)
    chosen = [t.strip() for t in args.targets.split(",") if t.strip()]

    load_start = load_average()
    rows = []
    for name in chosen:
        seeds, dct, timeout_ms = TARGETS[name]
        if not (BUILD / f"{name}_ff").exists():
            print(f"skip {name}: build/{name}_ff missing")
            continue
        print(f"=== {name}: FuzzForge {args.secs}s ===", flush=True)
        ff = run_fuzzforge(name, seeds, dct, timeout_ms, args.secs)
        print(f"    execs={ff['execs']} ({ff['execs_per_sec']:.0f}/s) "
              f"edges={ff['edges_covered']}/{ff['edges_instrumented']} "
              f"crashes={ff['unique_crashes']}", flush=True)
        print(f"=== {name}: libFuzzer {args.secs}s ===", flush=True)
        lf = run_libfuzzer(name, seeds, dct, timeout_ms, args.secs)
        print(f"    execs={lf['execs']} ({lf['execs_per_sec']:.0f}/s) "
              f"cov={lf['cov']} crashes={lf['crashes']}", flush=True)
        rows.append((name, ff, lf))
        save_results(name, ff, lf)

    md = ["# Campaign: FuzzForge vs libFuzzer on the portfolio parsers\n",
          f"Budget: {args.secs}s per tool per target, one core each, on a shared cloud VM "
          f"(load average {' '.join(load_start)} at start, {' '.join(load_average())} at end; "
          "absolute execs/s are noisy). Generated by `scripts/run_campaign.py`; every "
          "number is from this run.\n",
          "Coverage is each tool's own metric and the two are measured differently "
          "(FuzzForge: edge guards from `-fsanitize-coverage=trace-pc-guard`; "
          "libFuzzer: inline 8-bit counters), so compare execs/s and crashes across "
          "tools, and coverage only within a tool.\n",
          "| target | tool | execs | execs/s | coverage | unique crashes |",
          "|--------|------|-------|---------|----------|----------------|"]
    for name, ff, lf in rows:
        md.append(f"| {name} | FuzzForge | {ff['execs']} | {ff['execs_per_sec']:.0f} | "
                  f"{ff['edges_covered']} edges | {ff['unique_crashes']} |")
        md.append(f"| {name} | libFuzzer | {lf['execs']} | {lf['execs_per_sec']:.0f} | "
                  f"{lf['cov']} (8-bit ctrs) | {lf['crashes']} |")
    md.append("")
    (OUT / "campaign.md").write_text("\n".join(md) + "\n")
    print("\n" + "\n".join(md))
    print(f"wrote {OUT / 'campaign.md'}")


if __name__ == "__main__":
    main()
