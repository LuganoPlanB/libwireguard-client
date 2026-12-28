# Compare CPU, memory and throughput on Linux

Build the [independent peer](../docs/peer.md) and prepare the archives in
`deps.lock`. Choose an empty or new directory outside the source tree.
Use the same GCC Release toolchain, libc and workload throughout. Run the
tests as an ordinary user on loopback.

```sh
PYTHONDONTWRITEBYTECODE=1 python3 benchmarks/driver.py --inputs /absolute/locked/archives \
  --lab /absolute/scratch/interop-lab --cc /usr/bin/gcc --cxx /usr/bin/g++ \
  --jobs 4 --work-directory /absolute/fresh-scratch/comparison
```

The driver builds three Release profiles without downloading or installing
anything. It uses ccache when available, saves the build commands and
executables, and inspects all six binaries with `readelf`.

The 22 runs cover six profile and mode combinations in three balanced
repetitions, with empty baselines before and after. Run them sequentially.
Keep every result, including failures. Do not retry a slow or failed run.

Check `result.json` first. The driver also writes `matrix.json`, `elf.json`,
`comparison.json`, `negative-checks.json`, source snapshots and per-run
logs. A failure at any step fails the run. On interruption or timeout the
driver stops its build and measurement process groups.

## Choose a profile

| Profile | Additional configuration |
| --- | --- |
| Qualified production pool profile | No override: existing 1024-element cap per direction |
| Smaller experimental pool | `-DWGC_BENCHMARK_POOL_CAP=256` |
| Static C++ and GCC runtime | `-DWGC_BENCHMARK_STATIC_CXX=ON` |

The smaller profile uses the locked engine's existing compile-time resource
knob. Only bounded values 256, 512 and 1024 are accepted, and only with
benchmarks enabled. Its staged-packet capacity, crypto, protocol, timers and
workers remain unchanged. A comparison build is not a deployment qualification.

Use `--mode inline` for `WG_INLINE_CRYPTO=1` or `--mode workers` for
`WG_INLINE_CRYPTO=0`. These settings apply only to the measured client.
The default leaves the variable unset. Upstream selects inline processing
on hosts with four or fewer online CPUs.

For a single exploratory run, use `run.py` with `--consumer`, `--lab`,
`--profile`, `--mode` and `--work-directory`. Keep sanitizer timings separate.

## What the driver measures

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

See the [capacity worksheet and measured results](../docs/limits.md)
for queue limits, engine pools and resolver admission tests. The
`resilience-resource-limits` test checks the compiled sizes and overflow
guards, rejects resolver call 33 while 32 are active, then checks slot reuse.

## Check a saved run

Run the checker against the original matrix and ELF report.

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
