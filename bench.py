#!/usr/bin/env python3
"""Reproducible kvmrun benchmark harness.

usage: bench.py MAP BOT_A BOT_B [--seeds 11,22] [--runs N]
               [--backends native,kvm] [--sandbox] [--compare]
               [--cold-build] [--json OUT]

Per run: wall time, engine match time, peak RSS of the runner process tree.
--compare writes a replay per (backend,seed) run 0 and byte-compares them.
--sandbox also times `unswbc run --sandbox` per seed (with replay, included
in --compare byte comparison).
--cold-build measures one build+match per backend under a fresh cache dir.
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
import time

if os.name != "nt":
    import resource

HERE = pathlib.Path(__file__).resolve().parent
WIN = re.compile(r"(team [AB] wins|draw) after (\d+) rounds .*?\(([\d.]+)s\)")
INS = re.compile(r"team ([AB]) insns per turn: p50 (\S+)\s+p99 (\S+)\s+"
                 r"mean (\S+)\s+max (\S+)\s+\((\d+) turns\)")
ENG_INS = re.compile(r"engine insns total: ([\d.]+)M")


def _num(s: str) -> float:
    return float(s[:-1]) * 1e6 if s.endswith("M") else float(s)


def _parse_insns(stdout: str) -> dict | None:
    per_team = {}
    for team, p50, p99, mean, mx, turns in INS.findall(stdout):
        per_team[team] = {"p50": _num(p50), "p99": _num(p99),
                          "mean": _num(mean), "max": _num(mx),
                          "turns": int(turns)}
    eng = ENG_INS.search(stdout)
    if not per_team and not eng:
        return None
    out = dict(per_team)
    if eng:
        out["engine_total"] = float(eng.group(1)) * 1e6
    return out


# Wrap each run in a tiny python subprocess so RUSAGE_CHILDREN reports the
# max RSS of *this run's* process tree only — getrusage is a cumulative max
# and would otherwise leak peak compiler RSS into every later measurement.
_RSS_SNIP = ("import subprocess,resource,sys;"
             "cp=subprocess.run(sys.argv[2:]);"
             "open(sys.argv[1],'w').write("
             "str(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss));"
             "sys.exit(cp.returncode)")


def _peak_rss_windows(p) -> int:
    """PeakWorkingSetSize of a finished child; needs its still-open handle."""
    try:
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [(n, wintypes.DWORD) for n in
                        ("cb", "PageFaultCount")] + \
                       [(n, wintypes.c_size_t) for n in
                        ("PeakWorkingSetSize", "WorkingSetSize",
                         "QuotaPeakPagedPoolUsage", "QuotaPagedPoolUsage",
                         "QuotaPeakNonPagedPoolUsage",
                         "QuotaNonPagedPoolUsage",
                         "PagefileUsage", "PeakPagefileUsage")]

        pmc = PMC()
        pmc.cb = ctypes.sizeof(PMC)
        if ctypes.windll.psapi.GetProcessMemoryInfo(
                wintypes.HANDLE(p._handle), ctypes.byref(pmc), pmc.cb):
            return int(pmc.PeakWorkingSetSize)
    except (AttributeError, OSError):
        pass
    return 0


def run(cmd, env=None):
    """returns (CompletedProcess, wall_s, peak_rss_bytes)"""
    argv = [str(c) for c in cmd]
    t0 = time.monotonic()
    if os.name == "nt":
        p = subprocess.Popen(argv, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, text=True, env=env)
        out, err = p.communicate()
        wall = time.monotonic() - t0
        rss = _peak_rss_windows(p)
        return subprocess.CompletedProcess(argv, p.returncode, out, err), \
            wall, rss
    fd, rssf = tempfile.mkstemp(prefix="kv-rss-")
    os.close(fd)
    try:
        cp = subprocess.run([sys.executable, "-c", _RSS_SNIP, rssf] + argv,
                            capture_output=True, text=True, env=env)
        wall = time.monotonic() - t0
        raw = int(pathlib.Path(rssf).read_text() or 0)
        # ru_maxrss is KiB on Linux but bytes on macOS
        rss = raw if sys.platform == "darwin" else raw * 1024
    finally:
        os.unlink(rssf)
    return cp, wall, rss


def one_match(map_p, a, b, backend, seed, replay=None, env=None):
    cmd = [sys.executable, HERE / "kvmrun.py", map_p, a, b,
           "--backend", backend, "--seed", str(seed)]
    cmd += ["--replay", replay] if replay else ["--no-replay"]
    cp, wall, rss = run(cmd, env)
    m = WIN.search(cp.stdout)
    return {
        "rc": cp.returncode, "wall_s": round(wall, 3),
        "match_s": float(m.group(3)) if m else None,
        "result": f"{m.group(1)} round {m.group(2)}" if m else None,
        "rss_mb": round(rss / 2**20, 1),
        "insns": _parse_insns(cp.stdout),
        "stderr_tail": cp.stderr.strip().splitlines()[-40:] if cp.returncode else [],
        "replay": replay,
    }


def sandbox_run(map_p, a, b, seed, replay):
    cp, wall, rss = run(["unswbc", "run", map_p, a, b, "--sandbox",
                         "--seed", str(seed), "-o", replay])
    m = WIN.search(cp.stdout + cp.stderr)
    return {"rc": cp.returncode, "wall_s": round(wall, 3),
            "match_s": float(m.group(3)) if m else None,
            "result": f"{m.group(1)} round {m.group(2)}" if m else None,
            "rss_mb": round(rss / 2**20, 1), "replay": replay}


def med(rs, k):
    v = [r[k] for r in rs if r[k] is not None]
    return round(statistics.median(v), 3) if v else None


def compare_replays(named):
    """named: {label: path}. Returns (ok, details)."""
    blobs = {}
    for label, p in named.items():
        if p and pathlib.Path(p).exists():
            blobs[label] = pathlib.Path(p).read_bytes()
    if len(blobs) < 2:
        return None, {k: len(v) for k, v in blobs.items()}
    ref = next(iter(blobs.values()))
    return all(b == ref for b in blobs.values()), \
        {k: len(v) for k, v in blobs.items()}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("map"); ap.add_argument("bot_a"); ap.add_argument("bot_b")
    ap.add_argument("--seeds", default="11")
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--backends", default="native,kvm")
    ap.add_argument("--sandbox", action="store_true",
                    help="also time `unswbc run --sandbox` per seed")
    ap.add_argument("--compare", action="store_true",
                    help="byte-compare replays across backends/sandbox")
    ap.add_argument("--cold-build", action="store_true",
                    help="one build+match per backend under a fresh cache dir")
    ap.add_argument("--icount", action="store_true",
                    help="build bots+engine with KVMRUN_ICOUNT=1 and report "
                         "per-turn wasm instruction counts")
    ap.add_argument("--json", help="write results json")
    args = ap.parse_args()

    seeds = [int(s, 0) for s in args.seeds.split(",")]
    backends = args.backends.split(",")
    env0 = os.environ.copy()
    if args.icount:
        env0["KVMRUN_ICOUNT"] = "1"
    out = {"map": args.map, "a": args.bot_a, "b": args.bot_b,
           "seeds": seeds, "backends": {}}
    replay_paths = {}   # (backend, seed) -> path

    if args.cold_build:
        for be in backends:
            with tempfile.TemporaryDirectory(prefix="kvmrun-cold-") as td:
                env = dict(env0, XDG_CACHE_HOME=td)
                r = one_match(args.map, args.bot_a, args.bot_b, be,
                              seeds[0], env=env)
                out["backends"].setdefault(be, {})["cold_build"] = r
                print(f"[cold {be}] wall={r['wall_s']}s match={r['match_s']}s",
                      file=sys.stderr)

    for be in backends:
        ent = out["backends"].setdefault(be, {})
        for seed in seeds:
            runs = []
            for i in range(args.runs):
                replay = None
                if args.compare and i == 0:
                    replay = tempfile.mktemp(prefix=f"kv-{be}-{seed}-",
                                             suffix=".replay")
                    replay_paths[(be, seed)] = replay
                r = one_match(args.map, args.bot_a, args.bot_b, be, seed,
                              replay=replay, env=env0)
                runs.append(r)
                ins = r["insns"] or {}
                extra = (f" insns/turn A.p50={ins['A']['p50'] / 1e6:.1f}M"
                         f" B.p50={ins['B']['p50'] / 1e6:.1f}M"
                         if "A" in ins and "B" in ins else "")
                print(f"[{be} seed={seed} run{i}] {r['result']} "
                      f"match={r['match_s']}s wall={r['wall_s']}s "
                      f"rss={r['rss_mb']}MB{extra}", file=sys.stderr)
            # run0 may include a cold in-process build whose compiler RSS
            # inflates RUSAGE_CHILDREN — prefer warm runs for med/max and
            # report the (possibly cold) first-run wall separately.
            warm = runs[1:] or runs
            ent[f"seed_{seed}"] = {
                "match_s_med": med(runs, "match_s"),
                "wall_s_med": med(warm, "wall_s"),
                "wall_s_run0": runs[0]["wall_s"],
                "rss_mb_max": max(r["rss_mb"] for r in warm),
                "result": runs[0]["result"],
                "insns": runs[0]["insns"],
            }
            ent.setdefault("runs", []).extend(runs)

    if args.sandbox:
        sb = []
        for seed in seeds:
            replay = None
            if args.compare:
                replay = tempfile.mktemp(prefix=f"kv-sb-{seed}-",
                                         suffix=".replay")
                replay_paths[("sandbox", seed)] = replay
            r = sandbox_run(args.map, args.bot_a, args.bot_b, seed, replay)
            sb.append(r)
            print(f"[sandbox seed={seed}] {r['result']} wall={r['wall_s']}s",
                  file=sys.stderr)
        out["sandbox"] = {"wall_s_med": med(sb, "wall_s"),
                          "result": sb[0]["result"], "runs": sb}

    if args.compare:
        cmp_out = {}
        for seed in seeds:
            named = {be: replay_paths.get((be, seed)) for be in backends}
            if ("sandbox", seed) in replay_paths:
                named["sandbox"] = replay_paths[("sandbox", seed)]
            ok, sizes = compare_replays(named)
            cmp_out[seed] = {"identical": ok, "sizes": sizes}
            print(f"[compare seed={seed}] identical={ok} sizes={sizes}",
                  file=sys.stderr)
        out["replay_compare"] = cmp_out

    print(json.dumps(out, indent=1))
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps(out, indent=1))

    fails = []
    for be, ent in out["backends"].items():
        for r in ent.get("runs", []):
            if r["rc"] != 0 or r["result"] is None:
                fails.append(f"{be} rc={r['rc']} result={r['result']}")
        cb = ent.get("cold_build")
        if cb and (cb["rc"] != 0 or cb["result"] is None):
            fails.append(f"{be} cold_build rc={cb['rc']}")
    for r in out.get("sandbox", {}).get("runs", []):
        if r["rc"] != 0 or r["result"] is None:
            fails.append(f"sandbox rc={r['rc']} result={r['result']}")
    for seed, c in out.get("replay_compare", {}).items():
        # None means fewer than two replays were configured (for example a
        # native-only compiler-flags run); there is nothing to compare.
        if c["identical"] is False:
            fails.append(f"replay_compare seed={seed} identical={c['identical']}")
    for f in fails:
        print(f"FAIL: {f}", file=sys.stderr)
    return 1 if fails else 0


if __name__ == "__main__":
    raise SystemExit(main())
