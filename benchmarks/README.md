# Controlled Linux resource comparisons

These opt-in consumers measure the full client with the pinned independent Go
peer on unprivileged numeric loopback. They do not change the production default
profile or dependency sources. Use the same GCC Release toolchain, libc,
dependency archives and workload for every row. Do not compare sanitizer timing
against optimized timing. Run rows sequentially; retain every result.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/driver.py --inputs /absolute/locked/archives \
  --lab /absolute/scratch/interop-lab --cc /usr/bin/gcc --cxx /usr/bin/g++ \
  --jobs 4 --work-directory /absolute/fresh-scratch/comparison
```

The explicit archive directory must satisfy `deps.lock`; the independent peer
must be the already-built pinned Go lab described in the integration tests.
No input download, peer build or installation is attempted. The output must be
absent or empty and outside the source tree. The driver configures and builds
three isolated Release profiles before measuring, using identical flags and
the supplied compilers. It enables ccache when available, captures full verbose
commands, copies immutable measured executables/build metadata, and inspects
the actual six ELF binaries with `readelf`. It then executes the complete
22-row schedule sequentially: three rotated/reversed balanced repetitions of
the six full profile/mode combinations, with each empty baseline before and
after. Each row has a fresh report directory and run/process lifetime identity.
There are no retries; a failed row remains failed.

Outputs are `matrix.json`, `elf.json`, `comparison.json`, `negative-checks.json`
and `result.json`, with source snapshots, per-run reports and full logs. The
driver runs the checker and actual-evidence mutation regressions after traffic
finishes. A nonzero build, measurement, checker or regression exit fails the
driver. Build/measurement subprocess groups are cleaned on timeout/interruption.
All three profiles and both modes are bound to their actual binary identities.
The profile settings are:

| Profile | Additional configuration |
| --- | --- |
| Qualified production pool profile | No override: existing 1024-element cap per direction |
| Smaller experimental pool | `-DWGC_BENCHMARK_POOL_CAP=256` |
| Static C++ and GCC runtime | `-DWGC_BENCHMARK_STATIC_CXX=ON` |

The smaller profile uses the locked engine's existing compile-time resource
knob. Only bounded values 256, 512 and 1024 are accepted, and only with
benchmarks enabled. Its staged-packet capacity, crypto, protocol, timers and
workers remain unchanged. A comparison build is not a deployment qualification.

`--mode inline` passes the existing `WG_INLINE_CRYPTO=1` experiment knob only to
the measured child. `--mode workers` passes `0`, forcing the upstream pipeline
even with four or fewer online CPUs. Leaving the variable unset selects the
upstream automatic mode, which uses inline processing at four or fewer CPUs.
The library keeps that unset automatic default. The peer process is outside
client measurements. A single exploratory run can still use `run.py` with
explicit `--consumer`, `--lab`, `--profile`, `--mode` and `--work-directory`;
it is not a complete comparative qualification.

Both executables use `-O3 -DNDEBUG`, function/data sections, section garbage
collection and link-time stripping. The empty C++ consumer sleeps for two
seconds and references no client entrypoint; unused archive members are removed
by the linker. The full consumer pulls the static client/dependency closure.
Inspect exact final-link commands and `readelf -d/-SW` rather than inferring
runtime linkage from flags. Static C++ linkage still uses dynamic glibc.

The full workload verifies 210 exact 256-byte UDP round trips (ten warmup plus
200 latency samples), idles for two seconds, then transfers and checks eight
separate 1 MiB TCP bursts in both directions. Each connection finishes with a
write shutdown, peer EOF and an independently checked final byte count/hash.
It then idles for another two seconds and closes. The peer's ten-second
per-connection deadline remains in effect; the runner has a 45-second client
watchdog. Trial larger single-connection transfers that hit that deadline are
failures, not throughput samples. No protocol timeout is shortened or extended.

The runner samples only its owned client's procfs RSS, high-water RSS, threads,
descriptors and CPU ticks every 20 ms. `wait4` records process-wide CPU time,
raw lifetime high-water RSS and voluntary/involuntary context switches separately.
The wait4 high-water can include the child's fork/exec prelude; resource tables
and thresholds use post-exec procfs `VmHWM`, not that raw lifetime maximum. The
client counts completed blocking poll/condition waits, including timeout, as
a userspace wakeup proxy. It is not a kernel scheduler wakeup count. The runner
checks the owned threads' scheduler files for actual wakeup counters and
reports their absence explicitly. It does not use perf or alter host settings.
Quantized stage CPU samples are separate from precise lifetime CPU accounting.

Reports retain commands, child PID, source/binary hashes, observer definitions,
independent receipt log hashes, cleanup and host route/resolver fingerprints.
Only counts and hashes are logged; disposable keys are removed and checked
against retained logs. A failed operation, missing receipt, forced cleanup or
host configuration change invalidates that run. Use at least three complete
repetitions per full profile/mode, record ranges as well as medians, and do not
retry failed measurements into a passing summary.

`resilience-resource-limits` checks the current configuration snapshot and
compiled vendor sizes, arithmetic overflow guards, actual packet/command/UDP
quota boundaries, engine pool admission/reuse/free, and 32 held resolver
admissions with exact rejection of the 33rd call and subsequent slot reuse.
The resolver hold is deterministic test instrumentation; ordinary DNS and
TCP/UDP pressure suites provide independent transport coverage. See
[the resource worksheet](../docs/limits.md) for formulas and measured results.

After saving a fixed comparison matrix and ELF inspection records, enforce the
documented prospective regression bounds with:

```sh
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/check.py --matrix /absolute/scratch/matrix.json \
  --elf /absolute/scratch/elf.json --output /absolute/scratch/comparison.json
```

The checker requires distinct report paths, run identities, process lifetimes
and directories; exact row order/repetition; matching mode/environment and
profile/target for both modes; and the exact six unique ELF identities. It
re-inspects actual imports and strip state, including absence of dynamic
sodium/noisetun/lwIP. It requires every sampling stage and idle interval and
re-derives complete byte/hash integrity from actual logs before applying bounds.
`regressions.py` rejects corrupted copies of these real records, including
reused repetitions, cloned ELF rows, inline reports substituted for workers,
missing observations and a missing TCP receipt with its log hash updated.
These are controlled-host regression bounds, not a general performance guarantee.
