#!/usr/bin/env python3
"""Paired compiler-flag A/B benchmark for macOS GitHub Actions runners.

Every configuration is first built once, then measured in interleaved rounds
on the same runner. This pairs observations by machine image, CPU, toolchain,
seed, and approximate thermal state instead of comparing long contiguous
blocks. Raw bench.py JSON files and a markdown summary are written to outdir.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import statistics
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent.parent

CONFIGS = [
    ("baseline-O2-native", {}),
    ("generated-O3", {"KVMRUN_OPT": "-O3"}),
    ("thin-lto-O2", {
        "KVMRUN_OBJCFLAGS": "-flto=thin",
        "KVMRUN_CFLAGS": "-flto=thin",
    }),
    ("thin-lto-O3", {
        "KVMRUN_OPT": "-O3",
        "KVMRUN_OBJCFLAGS": "-flto=thin",
        "KVMRUN_CFLAGS": "-flto=thin",
    }),
    ("generic-codegen", {"KVMRUN_NATIVE_FLAGS": ""}),
]


def parse_args() -> argparse.Namespace:
    ap = argparse.ArgumentParser()
    ap.add_argument("map")
    ap.add_argument("bot_a")
    ap.add_argument("bot_b")
    ap.add_argument("--seeds", default="11")
    ap.add_argument("--runs", type=int, default=3,
                    help="interleaved warm measurement rounds per config")
    ap.add_argument("--backends", default="native")
    ap.add_argument("--outdir", default="/tmp/kvmrun-macos-opt")
    return ap.parse_args()


def bench_once(args, extra: dict[str, str], raw: pathlib.Path) -> tuple[int, dict | None, str]:
    env = os.environ.copy()
    env.update(extra)
    cmd = [
        sys.executable, str(HERE / "bench.py"), args.map,
        args.bot_a, args.bot_b, "--seeds", args.seeds,
        "--runs", "1", "--backends", args.backends,
        "--compare", "--json", str(raw),
    ]
    cp = subprocess.run(cmd, env=env, stdout=subprocess.PIPE, text=True)
    if not raw.exists():
        return cp.returncode, None, cp.stdout
    try:
        return cp.returncode, json.loads(raw.read_text()), cp.stdout
    except json.JSONDecodeError:
        return cp.returncode or 1, None, cp.stdout


def main() -> int:
    args = parse_args()
    outdir = pathlib.Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    backends = args.backends.split(",")
    active = []
    failures = []
    replay_blobs: dict[str, bytes] = {}
    cold: dict[tuple[str, str], float | None] = {}
    samples: dict[tuple[str, str], list[dict]] = {}

    # Build each flag set once before measurement. Besides removing compiler
    # time from warm samples, this preserves one replay per configuration for
    # the cross-config byte comparison below.
    for name, extra in CONFIGS:
        raw = outdir / f"{name}.build.json"
        print(f"[macos-opt] build+warmup {name}", file=sys.stderr, flush=True)
        rc, data, stdout = bench_once(args, extra, raw)
        if rc != 0 or data is None:
            failures.append(f"{name}: build/warmup rc={rc}")
            print(f"[macos-opt] {name} FAILED rc={rc}\n"
                  + "\n".join(stdout.splitlines()[-30:]), file=sys.stderr)
            continue
        active.append((name, extra))
        for backend in backends:
            ent = data["backends"].get(backend, {})
            runs = ent.get("runs", [])
            cold[(name, backend)] = runs[0].get("wall_s") if runs else None
            for r in runs:
                p = r.get("replay")
                if p and pathlib.Path(p).exists():
                    replay_blobs.setdefault(name, pathlib.Path(p).read_bytes())
                    break

    for round_no in range(args.runs):
        order = active if round_no % 2 == 0 else list(reversed(active))
        for name, extra in order:
            raw = outdir / f"{name}.round{round_no}.json"
            print(f"[macos-opt] round {round_no + 1}/{args.runs}: {name}",
                  file=sys.stderr, flush=True)
            rc, data, stdout = bench_once(args, extra, raw)
            if rc != 0 or data is None:
                failures.append(f"{name}: round {round_no} rc={rc}")
                print(f"[macos-opt] {name} round {round_no} FAILED rc={rc}\n"
                      + "\n".join(stdout.splitlines()[-30:]), file=sys.stderr)
                continue
            for backend in backends:
                runs = data["backends"].get(backend, {}).get("runs", [])
                if runs:
                    samples.setdefault((name, backend), []).append(runs[0])

    if len(replay_blobs) > 1:
        ref_name, ref = next(iter(replay_blobs.items()))
        for name, blob in sorted(replay_blobs.items()):
            if blob != ref:
                failures.append(f"replay differs: {name} vs {ref_name}")

    rows = []
    for name, _ in active:
        for backend in backends:
            rs = samples.get((name, backend), [])
            if not rs:
                continue
            match_samples = [r["match_s"] for r in rs if r["match_s"] is not None]
            rows.append({
                "config": name,
                "backend": backend,
                "warm_wall_s": round(statistics.median(r["wall_s"] for r in rs), 3),
                "warm_min_s": round(min(r["wall_s"] for r in rs), 3),
                "match_s": round(statistics.median(match_samples), 3) if match_samples else None,
                "rss_mb": round(max(r["rss_mb"] for r in rs), 1),
                "result": rs[0]["result"],
                "cold_wall_s": cold.get((name, backend)),
                "n": len(rs),
            })

    baseline = {
        row["backend"]: row["warm_wall_s"]
        for row in rows if row["config"] == "baseline-O2-native"
    }
    md = ["## macOS compiler-flag benchmark", "",
          "| config | backend | warm median s | vs baseline | warm min s | cold build+run s | match s | RSS MB | n | result |",
          "|---|---|---:|---:|---:|---:|---:|---:|---:|---|"]
    for row in rows:
        base = baseline.get(row["backend"])
        delta = ""
        if base:
            delta = f"{100.0 * (row['warm_wall_s'] / base - 1.0):+.1f}%"
        md.append(
            f"| `{row['config']}` | {row['backend']} | {row['warm_wall_s']} | "
            f"{delta} | {row['warm_min_s']} | {row['cold_wall_s']} | "
            f"{row['match_s']} | {row['rss_mb']} | {row['n']} | {row['result']} |")
    if len(replay_blobs) > 1:
        identical = not any("replay differs" in f for f in failures)
        md += ["", f"Replay bytes identical across configs: **{identical}**"]
    md += ["", "Negative `vs baseline` is faster. Measurements are interleaved warm rounds; cold build+run is reported separately."]
    (outdir / "summary.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))

    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
