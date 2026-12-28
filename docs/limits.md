# Resource and resilience qualification

Linux x86_64 is the current client target. The tests below use the full static
client and the pinned independent WireGuard Go peer with disposable identities.
They preserve the production protocol, timers, dependency pins and routing
policy. The security release blocks in [dependencies.md](dependencies.md) still
apply. This qualification does not establish support for another platform.

## Sustained recovery lane

`resilience-sustained-recovery` keeps one ordinary client process alive for at
least 7200 seconds of actual mixed work. The entire client, independent peer
and observers run in the offline QEMU guest described in
[verification.md](verification.md). There is no external NIC, host share or
host configuration change. Every observed client network operation must still
use its generation's single pinned UDP socket. The existing per-send,
per-packet and independent peer-send accounting remains enabled throughout.

The workload sends an integrity-checked UDP request every ten seconds. Each
minute it also resolves a unique name inside the tunnel, writes a 4096-byte
TCP burst, pauses the reader for 100ms, then consumes the exact response in
at most 127-byte pieces. The independent UDP control service injects a lost
sequence value, a duplicate and reordered values. The client verifies the
resulting sequence and a finite missing-message deadline, then remains idle
until the next round. At 30, 60 and 90 minutes, an additional established TCP
transfer precedes a real peer stop. The outstanding transfer must report an
error; that process then closes its tunnel, waits for the same peer endpoint
to restart and opens a new validated generation. A fresh protected UDP receipt
proves recovery. The client process and both observer PIDs remain the same.

The peer records authenticated handshake timestamps independently of client
status. Each peer lifetime must contain a production-timer rekey; wire capture
must also contain distinct handshake frames, advertised key indices and
subsequent protected transport. No clock changes or shortened timers qualify.
The 7200-second lane requires at least ten authenticated handshake observations
overall, in addition to the per-lifetime requirements.

Only counts, hashes, process/tuple identities and timestamps leave the guest.
Each raw guest trace and the complete guest packet capture have a 64MiB limit;
crossing a limit invalidates the run. Raw captures, traces and synthetic
credentials are removed before the sanitized report. Capture drops, observer
loss, missing receipts or cleanup errors invalidate the result.

With already authenticated guest inputs and a public SDK bundle prepared as
in `verification.md`, configure the ordinary build with:

```sh
cmake -S . -B /absolute/scratch/debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON \
  -DWGC_INPUT_DIR=/absolute/locked/archives \
  -DWGC_INTEROP_LAB_BINARY=/absolute/scratch/interop-lab \
  -DWGC_EGRESS_LAB_INPUT_DIR=/absolute/authenticated/debian \
  -DWGC_EGRESS_PROTECTED_BUNDLE=/absolute/public-sdk/bundle \
  -DWGC_RESILIENCE_RUN_SOAK=ON
cmake --build /absolute/scratch/debug --verbose -j4
ctest --test-dir /absolute/scratch/debug --output-on-failure \
  --no-tests=error -R '^resilience-sustained-recovery$'
```

The opt-in lane has a 7500-second CTest watchdog. The host runner has an
independent 7500-second VM watchdog and a finite per-client deadline. The
default build leaves the two-hour lane unconfigured; passing the shorter tests
does not imply a soak pass. The same runner accepts `--soak-seconds 280` for a
same-process, two-peer-lifetime smoke, or 140 for an observation/rekey smoke;
only 7200 qualifies the sustained requirement.

## Quiescent measurements and thresholds

The ordinary glibc consumer samples live ordinary scalar/array C++ allocations
(including nothrow allocation and sized deletion), `mallinfo2` live arena and
mmap bytes, `/proc/self/task`, and `/proc/self/fd`. It samples after flow
retirement has settled, not while callers retain a stream or datagram. The
descriptor count includes the sampler's directory descriptor and inherited
standard input/output/error. C++ allocation counts do not count vendor C
allocations or aligned C++ overloads; combined glibc live bytes cover the
ordinary process allocator separately. These values are not RSS or reserved
allocator arenas. Sanitizer allocators can report zero through `mallinfo2`;
ordinary-build measurements supply the resource-byte evidence.

After the first minute of warmup, every live-tunnel checkpoint must retain the
same C++ allocation, thread and handle counts. Live arena plus mmap bytes must
stay within 256KiB of that first warmed checkpoint. Before opening and after
every generation closes, the same process must return to zero tracked C++
allocations and its original thread/handle counts, with live allocator bytes
within 256KiB of its initial process baseline. Combining arena and mmap bytes
avoids mistaking glibc's allocation-source changes for growth. The thresholds
are regression bounds for this fixed workload, not an application memory
budget or a claim that arbitrary sustained workloads have been tested.

`resilience-outstanding-cycles` runs ten warmup cycles and 1000 measured cycles
in one ordinary native process. Every cycle closes with a DNS lookup, a TCP
dial to the fixture's intentionally silent address, and a UDP receive actually
waiting in native `poll`. All three calls must remain outstanding at close,
settle with CANCELED/CLOSED, and join within one second. Quiescent tracked
allocations and handles must return immediately to the original process baseline,
including all ten warmup cycles. After successful native joins, procfs task
visibility has a bounded two-second settlement window and must return to the
exact original count. The warmup thread must also disappear from its own procfs
task path before any baseline is taken; sanitizer runtime helper threads remain
in that baseline. A deterministic control holds a live thread beyond the
deadline and requires rejection. No workload is retried and no count allowance
is applied. Live glibc bytes retain the same 256KiB bound after warmup. An independent peer
serves only numeric loopback. Private inputs are removed and the peer is reaped
on failure too. This test exercises outstanding TCP connection establishment;
the existing TCP/UDP suites separately cover established-stream close.

`resilience-queued-DNS-close` deterministically holds a real owner UDP send
while close reaches flow cancellation, releases the hold and joins both calls.
Previously close shut its packet-output gate first, causing the queued DNS send
to report ERR_IF and the lookup to return INTERNAL while close returned OK.
Publishing flow cancellation before shutting the output gate lets a running
send finish and preserves the cancellation result. Genuine transport failures
retain the existing status/close reporting; the loss and gate-failure tests
remain required.

## Sanitizer scope and retained diagnostics

Use separate Clang ASan+UBSan and GCC TSan Debug build directories, with matching
compile and final-link sanitizer flags. Enable leak detection and fail-fast
diagnostics. The required deterministic TSan selection covers the owner queue
tests, concurrent and gated close, 1000 teardown cycles, UDP loss/pressure and
both resilience regressions. Runtime helper threads are initialized before
the existing tests take OS thread baselines. No sanitizer suppression is used.
The CMake-built first-party, noisetun and lwIP objects are instrumented. The
separate sodium build fixes its upstream optimization flags and is not
instrumented; neither the independent Go peer nor system shared libraries are
covered by these instrumentation claims.

An expanded unsuppressed TSan run also reports one upstream lock-order graph
in five keepalive/handshake lifecycle cases: timer callback run lock → static
identity lock → peer-map lock → peer state lock → timer run lock. The report's
identity→peer-map edge comes from `wg_device_set_private_key`. This bridge sets
the private key before creating its sole peer, then configures that peer before
`wg_device_up`; there is no runtime key or peer reconfiguration API. Its private
C reference peer uses the same order. During teardown `wg_device_down` stops
timers synchronously before peer removal. The configuration edge is therefore
separated from the live timer phase in this client lifecycle. This is a scoped
reachability argument, not a finding that upstream's general reconfiguration
API is safe. Preserve the unsuppressed reports; the dependency review release
gate remains in force. Do not describe that expanded TSan invocation as passing.

The existing capacities in `api.md` remain unchanged. The comparative resource
qualification and prospective regression bounds below supplement the sustained
run; dependency security and portability release gates remain in force.

## Observed sustained qualification

The 2026-12-28 run used GCC 14.2 Debug, the static dependency closure, glibc
2.41 and a two-vCPU offline guest, with `WG_INLINE_CRYPTO=1`, inner IPv6,
numeric outer IPv4 loopback and MTU 1420. The workload and all observers
completed; its complete sanitized report passed guest and host validation.
The historical guest and host each rejected nine mutations of that actual
evidence. A later host replay additionally checks successful mixed operations
and recovery, exact loss records, generation/socket/fault-window attribution,
healthy final closure and requested mode/duration. It does not change the
historical guest result. The host runner binds the requested soak duration to
the report; a shorter valid smoke cannot satisfy a 7200-second request.

| Observation | Result |
| --- | --- |
| Client workload / complete host lane | 7200.850s / 7273.773s |
| Continuous client / tunnel generations | One PID throughout / four generations |
| Real peer outages and protected recovery | Three; every recovery verified |
| Independent authenticated handshakes | 15 in each of four peer lifetimes; captured wire epochs also verified |
| Exact TCP / UDP / DNS receipts | 124 / 724 / 124 |
| Independent loss/duplicate/reorder sequences | 121 |
| Captured packets / capture drops | 5635 / zero |
| Live-tunnel quiescent checkpoints | 121; 31 tracked C++ allocations, 11 threads, 13 handles throughout |
| Combined live arena plus mmap bytes | 2,576,736–2,586,256 |
| After each of four generation closes | Zero tracked C++ allocations, one thread, four handles |
| Initial / closed live allocator bytes | 78,512 / 104,624–104,752 |

The three outage reads returned TIMEOUT. Their closes retained INTERNAL with
independently traced transport errors during the injected peer outage; the
last healthy close returned OK. Those intentional fault results are preserved,
rather than normalized into success. Every generation ended CLOSED and the
same process recovered through its provisioned endpoint. The expanded TSan
diagnostic qualification above remains separate from this passing ordinary
soak and from the passing unsuppressed deterministic TSan selection.

A retained sanitized report can exercise the same regression checks without
rerunning the workload:

```sh
python3 tests/stress/validate.py --report /absolute/sanitized/report.json \
  --expected-seconds 7200 --short-report /absolute/smoke/report.json \
  --output /absolute/scratch/replay.json
```

Alternatively configure `WGC_RESILIENCE_REPLAY_REPORT` with that real two-hour
report to register `resilience-real-evidence-replay`. Replay evidence describes
validation of the original observations; only a newly executed guest run
supplies new workload observations.

## Checked capacity worksheet

The selected production profile retains the existing constrained engine cap of
1024 elements in each direction and the upstream automatic worker selection.
The following are per-generation limits, including retained contexts until
release. DNS consumes the same UDP context quota as application datagrams.

| Resource | Limit and overflow behavior |
| --- | --- |
| TCP contexts | 32, including connecting and retained closed contexts; further dial returns RESOURCE |
| UDP contexts, including DNS | 32; further open returns RESOURCE with a null output |
| Admitted resolver calls | 32; call 33 returns RESOURCE before lookup; settled slots can be reused |
| Stream payload backing | `32 × (16384 + 4096) = 655360` bytes |
| Datagram payload backing | `32 × 2 × 8 × 1392 = 712704` bytes; sender metadata and publication flags are additional |
| UDP logical admission, each direction | 128 messages and 32768 payload bytes; rejection/drop never increases occupancy |
| Inner packet rings | 256 slots and 1048576 allocated bytes each direction; MTU 1420 further limits admitted payload to at most 363520 bytes each |
| Owner commands | 256 slots and 1048576 aggregate payload bytes; further post returns exhausted |
| Engine packet elements | 1024 outbound and 1024 inbound, including checked-out and recycled elements |
| Stack resources | 32 TCP PCBs, 32 UDP PCBs, 48 TCP segment slots and a 65536-byte heap |

The test obtains packet/command caps from the actual validated snapshot and
flow/lookup constants from their implementation headers. A narrow C test bridge
reads the compiled vendor options and `sizeof` values without exposing vendor
types through the public header. On this Linux x86_64 ABI, outbound and inbound
elements occupy 65632 and 65728 bytes respectively, including their fixed packet
buffers. Thus:

```text
first-party payload backing = 655360 + 712704 + 2×1048576 + 1048576
                            = 4513792 bytes
engine element backing cap  = 1024×(65632 + 65728) = 134512640 bytes
sum of these components    = 139026432 bytes
```

This sum is a checked component budget, not total process RSS or a total
allocation bound. Add object/queue metadata, allocator rounding, the bounded
128-slot handshake queue (65672 bytes per queued element), worker working
storage, lwIP pools, thread stacks, executable/shared mappings and caller-owned
storage. Stack reservation is separate from resident pages. The capped engine
pools allocate on demand, so their ceiling is much larger than observed RSS.
Closed-generation handles that the application retains still own storage;
release them to obtain the quiescent process baseline. Aggregate storage across
retained generations scales with those explicitly retained contexts.

`resilience-resource-limits` checks multiplication/addition overflow, fills the
actual ingress ring to 256 and rejects 257, fills command storage at both the
256-slot/1MiB boundary and the independent 16×65536-byte/1MiB boundary, and
checks cleanup. It opens 32 real UDP contexts and rejects 33. A deterministic
hold after real resolver admission proves 32 calls are admitted, call 33 is
RESOURCE, every held call settles without changing caller bytes and a slot is
then reusable. It fills the actual engine pool through `try_get`, rejects the
next acquisition, reuses returned storage and verifies every allocation is
freed. Existing TCP retained-quota, UDP per-flow/global message/byte pressure,
DNS transport and packet/owner tests cover their independent transport edges.

## Comparative Release measurements

The 2026-12-28 comparison used GCC/G++ 14.2.0, glibc 2.41, Linux
6.12.118+deb13-amd64 x86_64 and ordinary UID 1001. All profiles use the same
locked static third-party closure, `-O3 -DNDEBUG`, function/data sections,
section garbage collection and final stripping. Sodium retains its common
upstream `-O2` build in every row. The benchmark implementation and exact
commands are in [benchmarks/README.md](../benchmarks/README.md).

There were three sequential complete repetitions of each full-client row and
two repetitions of each empty baseline: 22 runs, all passing. Each full run
checks 210 UDP echoes, 200 latency samples, two two-second idle intervals and
eight separately completed 1MiB TCP bursts in both directions, including peer
final byte/hash receipts. Throughput includes connection setup and teardown.
The fixed matrix took 247.376 seconds. Trial larger single-connection transfers
that hit the fixture's ten-second deadline remain failed exploratory evidence
and do not supply throughput samples.

| Stripped executable | Bytes | ELF needed shared objects |
| --- | ---: | --- |
| Empty consumer, either C++ linkage | 14472 | libc |
| Full client, ordinary C++ linkage | 803272 | libstdc++, libgcc_s, libc, dynamic loader |
| Full client, static C++/GCC runtime | 926480 | libc, dynamic loader |

The 256-element comparison has the same executable byte count as the normal
profile. The empty consumer references no client entrypoint; the linker removes
unused archive members. The full executable contains the client and required
static third-party code; neither variant imports sodium, noisetun or lwIP as a
shared library. Static C++ linkage adds 123208 file bytes while glibc remains
dynamic. This replaces the earlier incomplete size comparison with an actual
final-link observation, rather than an archive size or shared-sodium estimate.

CPU and latency values below are medians. RSS gives the observed range across
runs; throughput ranges are retained alongside medians in the reports. RSS is
post-exec procfs `VmHWM`, not wait4's raw lifetime high-water, which can include
the child's fork/exec prelude. CPU includes the complete client lifetime and
excludes the independent peer and host observer.

| Pool / mode / C++ linkage | Peak RSS KiB | Idle RSS KiB | Client CPU s | MiB/s each direction | UDP p95 µs |
| --- | ---: | ---: | ---: | ---: | ---: |
| 1024 / inline / ordinary | 7216–7260 | 7028–7260 | 0.426 | 1.792 | 80.739 |
| 1024 / workers / ordinary | 7712–7752 | 7172–7752 | 1.389 | 0.484 | 92.641 |
| 256 / inline / ordinary | 7196–7264 | 7004–7264 | 0.409 | 2.663 | 78.555 |
| 256 / workers / ordinary | 7588–7764 | 7084–7764 | 1.274 | 0.594 | 90.537 |
| 1024 / inline / static | 5468–5532 | 5276–5532 | 0.416 | 2.307 | 79.457 |
| 1024 / workers / static | 5944–6044 | 5372–6044 | 1.270 | 0.594 | 93.042 |

The empty ordinary consumer peaked at 1484–1488KiB RSS and the empty static-C++
invocation at 1336–1460KiB; both binaries are identical because no C++ runtime
symbol is needed. Their median CPU times were 0.001037 and 0.000881 seconds.
Full-client ordinary inline throughput ranged 1.453–1.900MiB/s and ordinary
workers 0.464–0.517MiB/s. Three repetitions of this loopback workload do not
establish a general throughput advantage or a platform-wide performance bound.

Inline mode had 11 idle threads including main and 12 at peak with the caller's
writer. Worker mode had 21 idle threads and 22 at peak on this host. Observed
descriptor peaks were 20 and 28; the idle workload retains its provisioned UDP
context before transfer and releases it afterward. The existing upstream
automatic mode uses inline processing at four or fewer online CPUs and a
bounded worker count otherwise; `WG_INLINE_CRYPTO=1` is an explicit existing
experiment knob. `WG_INLINE_CRYPTO=0` forces the pipeline even at four or fewer
CPUs; leaving the variable unset selects automatic mode. The table's worker
rows use that explicit zero override. It does not change the protocol, crypto, rekey timers or
destination policy.

The owned client threads' scheduler files expose context switches but no actual
`nr_wakeups` counter. Actual scheduler wakeups are therefore unavailable here.
Completed blocking poll/condition waits, including timeout, provide a separately
named userspace wakeup proxy: about 1–3 returns per second during these idle
intervals. Median voluntary/involuntary process context switches were
53190/24 (ordinary inline), 116107/222 (ordinary workers), 52106/15 (small inline),
110010/135 (small workers), 52371/17 (static inline) and 110160/97 (static workers).
These are not interchangeable with wakeups. Sampled idle CPU was 0–0.51% of
one core in inline mode and 3.03–4.55% in worker mode, with 10ms CPU tick
quantization. Wait-return counts alone do not describe worker spinning cost.

The smaller pool reduces the theoretical element ceiling to 33628160 bytes and
the checked component sum to 38141952 bytes. It did not reduce observed RSS
materially because this workload never fills either pool. Retain the previously
qualified 1024-element production cap and upstream automatic workers: this
small controlled workload does not justify reducing burst headroom fourfold or
replacing platform-dependent worker selection. The smaller setting remains a
bounded benchmark-only comparison. Inline and static-runtime results provide
deployment tradeoffs; no global environment mutation or new public API is added.
The sustained proof is reused only for its byte-identical workload/archive and
inputs, not attributed to the experimental 256-element build.

## Prospective controlled-host regression bounds

These bounds are for the same optimized fixture, toolchain and workload. They
are regression alarms, not an application's memory or latency guarantee.
`benchmarks/check.py` verifies all measurement input/log identities and enforces:

| Check | Bound |
| --- | --- |
| Empty / ordinary full / static-runtime full file bytes | 16384 / 900000 / 1030000 |
| Full-client post-exec peak RSS | Inline ≤10240KiB; workers ≤12288KiB |
| Complete client CPU per run | ≤5 seconds |
| Median throughput, each direction | Inline ≥0.75MiB/s; workers ≥0.25MiB/s |
| Median UDP p95 | ≤2000µs |
| Observed threads / descriptors in this caller workload | Inline ≤13, workers ≤23 / ≤32 |
| Sampled idle CPU, one core | Inline ≤2%; workers ≤6% |
| Idle blocking-wait returns | ≤50 per second, with actual wakeup availability reported separately |

All future rows still require exact peer receipts, integrity, finite deadlines,
complete cleanup, unchanged host configuration and zero failed/skipped runs.
The capacity tests retain exact limits and RESOURCE outcomes independently of
these performance margins. Dependency security release blocks and native port
qualification requirements are unchanged.

## Reproducible driver validation

The tables above retain the original measured observations. A subsequent fresh
run used the repository's complete `benchmarks/driver.py` command, including
three isolated builds, the balanced 22-row schedule, actual six-target ELF
extraction, strengthened checker and actual-record mutation regressions.
The complete driver finished in 301.091 seconds with 22 successful runs and
zero measurement, checker or regression failures. No measurement was retried.
All six ELF records matched fresh binary inspection; executable sizes remained
14472, 803272 and 926480 bytes for empty, ordinary full and static-runtime full.

| Fresh profile / mode | Peak RSS KiB | Median client CPU s | Median MiB/s each direction | Median UDP p95 µs |
| --- | ---: | ---: | ---: | ---: |
| 1024 ordinary / inline | 7224–7264 | 0.421 | 1.876 | 72.113 |
| 1024 ordinary / forced pipeline | 7660–7764 | 1.377 | 0.493 | 88.494 |
| 256 ordinary / inline | 7260–7268 | 0.425 | 1.532 | 74.487 |
| 256 ordinary / forced pipeline | 7656–7740 | 1.315 | 0.545 | 90.407 |
| 1024 static C++ / inline | 5536–5612 | 0.416 | 1.900 | 78.445 |
| 1024 static C++ / forced pipeline | 6016–6136 | 1.336 | 0.542 | 87.452 |

The checker now requires unique run/report/process lifetimes and directories,
matching mode and actual environment, and each profile's own consumer in both
modes. It requires the exact six unique ELF targets, re-inspects imports/strip
state, checks complete sampling stages and idle intervals, and re-derives the
fixed workload's integrity from retained client and independent peer logs.
These requirements supersede the earlier checker's incomplete identity checks.

All 18 actual-record negative checks rejected corrupted evidence, including
reusing the first repetition in every group, six copies of one ELF record,
substituting inline records for workers, wrong mode environment/profile binary,
missing stages/idle metrics, wrong workload or integrity, missing peer cleanup,
empty host fingerprints, forged imports/strip state and a missing TCP final
receipt whose log hash had been updated. A valid cloned-record control passed
before the missing-receipt mutation. Original records remain unchanged; mutated
copies are separate fixtures. This validation does not reinterpret historical
exploratory failures as successful runs or extend the sustained proof to an
experimental resource profile.
