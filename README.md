# kvmrun

A fast match runner for `unswbc` dragon battles: compiles
the judge engine and both bots' wasm to C via `wasm2c`, links everything into
a single binary, and plays a whole match — roughly **50–100× faster** than
`unswbc run --sandbox`, with byte-identical replay output.

## Backends

- **`native`** — links the wasm2c output and the wasm-rt runtime into a normal
  Linux binary. Bots run as host pthreads.
- **`kvm`** — links the same code into a freestanding ELF loaded into a minimal
  VM guest on a single vCPU. Guest threads are cooperative contexts scheduled
  in-guest; the guest has its own tiny libc (`guest/`), a demand-paged heap
  backed by guest-managed page tables, and per-thread demand-paged stacks.
  Synchronisation and I/O go through hypercalls (`abi.h`): an MMIO doorbell
  plus per-thread mailbox pages, futex wait/wake, and a replay-write call.
  The hypervisor driver is platform-native:
  - **Linux** → `vmm.c` over `/dev/kvm`
  - **Windows x64** → `vmm_whpx.c` over the Windows Hypervisor Platform
    (WinHvPlatform.dll, loaded dynamically — needs the "Windows Hypervisor
    Platform" feature or the Hyper-V role). WHPX memory exits carry no write
    data, so the MMIO doorbell's mailbox pointer is recovered by decoding the
    guest's store instruction; FS/GS-base MSRs are emulated in the VMM.
  - **macOS arm64** → `vmm_hv.c` over Hypervisor.framework (needs the
    `com.apple.security.hypervisor` entitlement — `kvmrun.py` ad-hoc
    signs the vmm binary). Apple Silicon runs arm64 guests only, so the
    guest is ported to aarch64: `guest/entry_arm64.S` (entry, VBAR_EL1
    vectors, ctx switch, setjmp), arm64 page-table descriptors via
    `guest/arch.h` (TLS on TPIDR_EL0/EL1 plays the fs:0/fs:8 role), and
    `guest/guest_arm64.ld`. The doorbell is a stage-2 abort — ESR SRT
    names the stored register, so the mailbox GPA comes straight from
    the vcpu register file with no instruction decode. Guest RAM is
    demand-mapped in 2MiB chunks on stage-2 exits, like WHPX.

  The shared hypercall dispatch, futex parker, ELF loader, replay writer and
  stats live in `vmm_common.h` — guest-input validation is single-sourced
  across all three drivers.

The VM backend exists to mirror the real judge's single-CPU contention model:
all bot threads share one vCPU, so CPU-point accounting and wall-clock races
behave like the production sandbox rather than an SMP host.

## Pipeline

For each bot (`.wasm` file or source directory):

```
source dir --(unswbc clangtool)--> bot.wasm
bot.wasm --(metering, if absent)--> metered.wasm
metered.wasm --(wasm-opt -O3, if binaryen>=133)--> opt.wasm   # optional
opt.wasm --(unatomic.py)--> lowered.wasm   # threads/atomics -> single-threaded
lowered.wasm --(wasm2c -n bota|botb --enable-exceptions)--> bot.c/.h
bot.c --(clang -O2 -march=native / -mcpu=native on arm64)--> bot.o
engine.wasm --(wasm2c -n engine)--> engine.c --(clang)--> engine.o
```

wasm2c can also emit several translation units (`--num-outputs`,
default `min(8, ncpu)` — set `KVMRUN_SPLIT=1` for a single TU): the
shards compile in parallel, which cuts cold-cache build time by ~30%.
Split shards become extern symbols, so cross-TU inlining is lost;
`KVMRUN_OBJCFLAGS=-flto=thin KVMRUN_CFLAGS="-flto=thin -fuse-ld=lld"`
restores it at link time (replays remain byte-identical).

`host.c` then runs a judge-faithful match: pipes for stdin/stdout,
ENDTURN/stdin-park/exit semantics, 10 s wall clock per turn, CPU-point metering
through the injected `wasmer_metering_*` globals, a virtual clock, and seeded
per-dragon xoshiro RNG (`sha256("{seed:016x}-{team}\0{dragon_id}")`).

Every stage is content-addressed under `~/.cache/kvmrun/` (respects
`XDG_CACHE_HOME`), so rebuilt bots only recompile what changed and repeated
match runs start instantly.

## Benchmarks

Measured on a 12th-gen i7-12700 (20 threads), `kami` vs `apex-v48`, official
maps only, metered matches with replay writing enabled. Times are
engine-reported match durations over 2–3 runs per seed (median), warm build
caches. Replays verified **byte-identical** across `native`, `kvm`, and —
where run to completion — `--sandbox`, on every seed shown.

The host was under ordinary desktop load (~4–6 busy cores of background
apps); run-to-run spread on `help.map` reached ~30 %, so treat absolute
times as ±15 % and lean on the sandbox-vs-kvmrun ratio measured in the
same session.

| map | match length | `unswbc run --sandbox` | kvmrun `native` | kvmrun `kvm` | replay parity |
|---|---|---|---|---|---|
| `arena.map` | 44–46 rounds | 30.9–31.1 s wall | **0.6–0.8 s** (~40–50×) | **0.5–0.8 s** (~40–60×) | identical (seeds 11, 22) |
| `schooltime.map` | 155 rounds, 6,574 turns | ~20–30 min (projected) | **18.4 s** (~65–100×) | **19.7–25.4 s** | identical (seeds 11, 22) |
| `help.map` | 500 rounds, ~62k turns | not measured (hours) | **373–429 s** | **454–608 s** | identical (seed 11) |

Work done per `schooltime` match (exact `kvmrun_icount` instrumentation):
~107 G executed wasm ops — team A 9.7 G (797 turns), team B 96 G (5,777
turns), engine 1.3 G — ≈ 6 Gwasmops/s sustained on this host.

Reproduce: `python3 bench.py MAP BOT_A BOT_B --seeds 11,22 --runs 3
--backends native,kvm --sandbox --compare` — always compare on the same
explicit seed set and run serially (concurrent jobs skew both timing and
the per-run peak-RSS sample).

The schooltime sandbox run was killed at round 51/179 after ~6 minutes
(~5–8 s/round and growing with the dragon count); its own pace implies
~20–30 minutes to elimination.

Note that `kvm` can be *slower* than `native` on mid-size matches — that is
the point: one vCPU serialises all bot threads, mirroring the judge's
CPU-point contention model instead of spreading bots across host cores. On
`help.map` the two backends are within noise of each other; run-to-run
variance on a loaded host reaches ±10 %, so treat differences below that as
unresolved.

### Performance notes (this vs the original implementation)

- **rdtsc guest clock** — `clock_gettime` used to be an `HC_NOW` hypercall
  (VM exit) per call; it is now a calibrated TSC read resynced every ~4 s.
  VM exits on `help.map`: ~68k → ~5.5k.
- **Per-primitive wait queues** — guest mutex/cond/futex/join waiters went
  from a global blocked-list scan to intrusive O(1) queues, and
  `pthread_join` is real now (it used to be a no-op that returned without
  waiting and handed back no return value).
- **Event-driven poller** — host writes kick the turn poller only on real
  events (ENDTURN / PARK / exit / first park) instead of broadcasting on
  every output chunk; also fixes a check-then-wait lost-wakeup race.
- **Allocator repair** — stale `heap_tail` after block split/coalesce
  orphaned freed blocks: `help.map` kvm RSS was ~2.2 GB with the bug, now
  ~0.7 GB.
- **wasm2c segue** — on hosts with `fsgsbase` (any modern Intel/AMD) generated
  code is built with `WASM_RT_ALLOW_SEGUE=1`: linear-memory accesses go
  through `%gs` (base = the wasm memory) instead of an explicit base add on
  every load/store. In the KVM backend `gs` becomes per-context state —
  `gctx_switch` saves/restores it, and the VMM sets guest CR4.FSGSBASE only
  when CPUID leaf 7 advertises it. On a loaded box `schooltime.map` in-guest
  time measured 56.9 s → 47.8 s (indicative, not a clean benchmark).
- **binaryen `wasm-opt` pass** — when a ≥ 133 `wasm-opt` is on `PATH`, the
  metered module is optimised before lowering: ~18–22 % fewer static ops
  (`bota` 328k → 256k, `botb` 624k → 513k), end-to-end gains of roughly
  1.1–1.25× on this workload. Replays stay byte-identical; the pass is a
  no-op without the tool (`KVMRUN_NO_WASMOPT=1` to force off).
- **Parallel TU shards** — generated C is split across `--num-outputs`
  shards compiled concurrently: cold-cache two-bot builds dropped ~30 %
  (~60 s → ~42 s on this host). On a fully cold cache, `unswbc`'s own
  judge-clang bot builds dominate the first match (~110 s total here).
- Wall time on `help.map` (seed 11): see the table above — the earlier
  ~172 s figure was measured on a quieter host; today's loaded-host
  medians are ~400 s native / ~530 s kvm. `-O3` now measures ~5 % ahead
  of `-O2` on generated code (`KVMRUN_OPT=-O3` to try it).
- Security hardening and test coverage are documented in `SECURITY.md`.

## Requirements

- Linux (tested), macOS (arm64 tested — `native` produces byte-identical
  replays vs the official sandbox), or Windows (tested on Server 2022
  with llvm-mingw — real matches run), Python ≥ 3.11 (unswbc needs
  `tomllib`; on older interpreters `pip install tomli` works as a shim).
  On Windows a mingw-compatible clang is required — MSVC `cl` is not
  supported and plain LLVM lacks libc headers; install `llvm-mingw`.
  `host.c` resolves `<pthread.h>`/`<unistd.h>` through the
  `win32/include` shims and `runner` links as `runner.exe` with no
  libwinpthread dependency (`clock_gettime` is shimmed over QPC/FileTime).
- `clang` (clang-cl / mingw clang on Windows); on Linux also `ld`
  (guest ELF link). On Windows the guest ELF objects are cross-compiled
  with `-target x86_64-unknown-linux-gnu` and linked via `clang -fuse-ld=lld`
  (llvm-mingw ships `ld.lld`); on macOS arm64 the guest is
  `-target aarch64-unknown-linux-gnu` and also needs `ld.lld`
  (`brew install llvm` — Xcode's `ld` can't emit ELF)
- [wabt](https://github.com/WebAssembly/wabt) `wasm2c`; exception support
  is required — kvmrun passes `--enable-exceptions` only when the binary
  advertises it (removed in newer wabt, where exceptions are always on)
- [simde](https://github.com/simd-everywhere/simde) headers — wasm2c emits
  `<simde/wasm/simd128.h>` for SIMD-enabled modules. Auto-detected under
  `/opt/homebrew/include`, `/usr/local/include`, `/opt/local/include`
  (override with `SIMDE_INC` or `CPATH`). Needs a package that ships the
  `wasm/` module (e.g. Arch `simde`, Homebrew `simde`); Debian/Ubuntu's
  `libsimde-dev` is too old — install from the upstream source tree.
- the `unswbc` package (the judge toolchain, engine wasm, and metering pass):
  `uv tool install unswbc` — auto-detected from the `unswbc` console script's
  venv, an importable install, or `~/.local/share/uv/tools/unswbc`
- for the `kvm` backend: usable `/dev/kvm` on Linux, the Windows
  Hypervisor Platform on Windows x64 (WHPX), or Hypervisor.framework on
  macOS arm64 (the binary is ad-hoc signed with the
  `com.apple.security.hypervisor` entitlement at build time; requires
  macOS 11+ on Apple Silicon). The arm64 guest is compile-verified but
  not yet runtime-verified on hardware — `--backend native` is the
  proven path on macOS.

### Environment overrides

| var | meaning |
|---|---|
| `UNSWBC_PKG` | site-packages dir containing the `unswbc` package |
| `WABT_BIN` | dir containing `wasm2c` (or `WABT` = prefix with `bin/`) |
| `SIMDE_INC` | extra include dir probed for `simde/wasm/simd128.h` (before the built-in list) |
| `XDG_CACHE_HOME` | cache root (default `~/.cache`) |
| `KVMRUN_OPT` | optimization level for generated objects (default `-O2`) |
| `KVMRUN_NATIVE_FLAGS` | replaces autodetected CPU codegen flags (empty disables them; used by the macOS CI A/B benchmark) |
| `KVMRUN_SPLIT` | TU shard count for generated C (`--num-outputs`); default `min(8, ncpu)`, `1` disables |
| `KVMRUN_NO_WASMOPT` | `1` skips the optional binaryen `wasm-opt -O3` pass |
| `WASM_OPT` | path to a `wasm-opt` binary (else `PATH` lookup; requires version ≥ 133) |
| `KVMRUN_DEPTHCOUNT` | `0` disables wasm call-depth counting |
| `KVMRUN_PROF` | build guest objects with `-finstrument-functions` |
| `KVMRUN_ICOUNT` | `1` instruments every module with a `kvmrun_icount` global — per-turn and total raw wasm instruction counts are printed after the match and parsed by `bench.py --icount` |
| `KVMDBG=1` | VMM hcall histograms / single-step dumps |

### Instruction counts

`KVMRUN_ICOUNT=1` runs `icount.py` between metering and unatomic: it
appends one exported `i64` global and emits `icount += N` before every op
that may not fall through — control ops (`br*`/`call*`/`return`/`throw`/…)
plus every op that can trap (`unreachable`, integer div/rem, float→int
truncations, all loads/stores, table ops, bulk memory ops, atomics).
An op is therefore counted iff control reaches it: counts stay exact even
when a trap aborts a segment mid-way, and ops that are never reached are
never counted. Metering's own injected sequences
(`_check`/`_charge`/`_charge_length`) are recognized and excluded, so
counts cover the module's real ops only — the official weighted CPU-point
accounting is untouched.

```
team A insns per turn: p50 5.4M  p99 19.9M  mean 5.9M  max 23.2M  (131 turns)
engine insns total: 103.56M
```

Counts are wasm opcodes actually executed (each `block`/`loop`/`end`/`br`
counts once; `unatomic` helper functions are not included). Per-backend
runs are deterministic; backends can differ by a few percent where a
module's executed path depends on host-interaction timing (e.g. how many
`poll_oneoff`/`read` iterations a wait takes). Replays stay byte-identical
regardless of instrumentation.

## Usage

```
python3 kvmrun.py MAP BOT_A BOT_B \
    [--backend native|kvm] [--replay FILE] [--seed N] [--debug N] [--no-replay] [-v]

python3 kvmrun.py --batch JOBSFILE [--jobs N] [--backend native|kvm] [--seed N]
```

- `BOT_x` — a `.wasm` file, or a bot source directory built via unswbc's
  judge clang.
- `--seed` — match RNG seed (default random). The same seed gives
  byte-identical replays across the native and kvm backends.
- `--batch` — one `MAP BOT_A BOT_B [REPLAY|-]` per line (`#` comments and
  blank lines skipped). Unique bot pairs build once; matches run
  concurrently; cache writes are atomic.

Verify parity against the official sandbox:

```
unswbc run MAP A B --sandbox -o official.replay
python3 kvmrun.py MAP A B --backend kvm --seed S --replay kvm.replay
cmp official.replay kvm.replay
```

## Layout

```
kvmrun.py    build/run driver and cache
unatomic.py  wasm threads/atomics lowering pass
host.c       match host (native binary or in-guest payload)
vmm.c        minimal KVM VM (single vCPU, MMIO doorbell hypercalls)
abi.h        guest <-> VMM contract (memory map, hcall numbers)
guest/       freestanding guest environment: entry.S, guest.ld,
             klibc.c (page tables, heap, demand-paged stacks),
             gthr.c (cooperative scheduler), include/ (tiny libc)
wasm-rt/     vendored wasm2c runtime (Apache-2.0, from wabt) with fixes:
             exception payloads grow dynamically and the call-depth
             counter is restored on exception unwind
```

## License

Apache-2.0. `wasm-rt/` is a vendored copy of the wabt wasm2c runtime,
Apache-2.0, Copyright WebAssembly Community Group participants.
