# Windows C API contract coverage

Run `tests/windows/client-contract.Tests.ps1` with new owned scratch and the
locked inputs. It requires the exact 91 named tests in Debug and Release,
including both inline and worker pipelines. Keys are generated only in memory;
the peer receives its synthetic profile over inherited pipes, never arguments
or files. Only its numeric IPv4 loopback UDP socket carries encrypted traffic.

| Portable group | Native Windows coverage |
| --- | --- |
| `tests/api/header.{c,cpp}` | The original sources link the real SDK; they check status names, all status ordinals, null/output guards and declarations. `windows-contract-api-symbols` compares all 21 public definitions to the unchanged header and rejects duplicate entries. The ten existing private C bridge definitions have a separate exact inventory. |
| Documented declarations and ownership example | Both original `docs/api.md` C code blocks compile as C17 and C++20; additional uncompiled blocks are rejected. |
| C configuration validation | The unchanged `config_harness.c` runs all 92 rows, including short layouts, unsupported hooks, address/MTU/route/key/PSK limits and output clearing. It also runs allocation and positive host-guard cases. |
| Configuration ownership and key lifetime | The unchanged `config_snapshot.cpp` runs ownership, replacement and both exception kinds. A separate compilation of the exact config backend observes every real wipe; snapshot storage, caller overwrites and temporary key wipes retain the portable assertions. Native lifecycle cases also inspect the original SDK's 96 owned key bytes immediately before deallocation. |
| Configuration backend parity | The original `config_parity.cpp` compares the pinned public backend against the validator, in a separate process with normal sodium initialization. |
| Exception boundary | The original `boundary_harness.c` and `boundary_double.cpp` run all four modes: 18 entry rows, 19 callback rows, 19 worker rows and the positive host guard. They include standard/nonstandard/allocation exceptions, ordinary errors, output mutation before failure, ownership transfer, held-scope cleanup, exact lifetime flags and both missing-precondition controls. Native wait observation replaces the Linux poll observer; the actual SDK C API object calls only the private operation double. |
| Host-operation controls and imports | Test-only IAT interception blocks/counts actual `socket`, `connect` and `getaddrinfo` imports, including ordinal imports resolved against loaded Winsock. A real socket attempt is the positive control. Normal configuration/policy lanes require zero attempts. The source/import/production-archive gates remain independent and also run for tests-off builds. This is bounded test observation, not process-wide egress qualification. |
| `tests/policy` | The original decisions, engine AllowedIPs comparisons, IP envelopes, related errors, flow admission and 32,000 deterministic length mutations run against the real private dependencies. The test bridge selects Winsock's endpoint constants on Windows. |
| Owner packet ownership | Native `packets` checks chained pbuf copying without transferring/freeing caller ownership, exact TX/RX copies, read headroom, queue/byte pressure, batch-prefix admission/drop counts, short-buffer consumption, cancellation and repeated close. The original C vendor callback driver is reused. |
| Owner scheduling and lifetime | Native queues, timers, deadlines and allocation-fault cases check actor affinity, owner-only APIs, bounded copied commands, FIFO, timed-out commands, restart, startup rollback and slot reuse. The 13 original owner cases now also execute as native Windows consumers, with controlled native call boundaries described below. |
| Real lifecycle | A separate peer process drives real C17 open/status, seven unknown status layout/version controls, four null controls, static IPv6 owner startup, PSK authentication, UDP echo, TCP partial write/read progress, FIN/EOF, copied hostname identity, wrong-key/silent deadlines, eight simultaneous process-slot admissions, concurrent close, 25 warmed open/double-close/release cycles, retained stale stream/datagram handles and observed admitted receive cancellation. Every case runs with inline and worker modes. |
| Resource and teardown faults | Test-executable allocator replacement walks startup C++ acquisitions with bad-allocation and nonstandard exceptions, checking cleared outputs and immediate reopen. A separate executable compiles the exact engine bridge with test-only C allocation, device acquisition, key configuration and post-device-up failure substitutions; the last case requires live workers to settle before reopen. `std::nothrow` owners correctly map a null allocation to resource even when their allocator contained a nonstandard exception; direct C-boundary injections retain exact internal/resource distinctions. The ordinary lifecycle executable uses the original SDK bridge. |
| Platform-specific instrumentation | ELF linker wrappers, `/proc` descriptors, pthread-failure injection and ELF sanitizer closure remain Linux checks. Windows equivalents use actual native runtime/socket tests, IAT positive controls, COFF definition/import gates, native handles, allocator rollback and isolated consumer objects. They do not claim identical kernel fault sites. |

The isolated IPv4 peer uses the pinned raw lwIP echo path, including real TCP
receive windows, acknowledgment credit, retransmission and ordered FIN. It
keeps finite TX/RX rings and never touches lwIP from engine callbacks. The
20,000-byte partial transfer and five-second total budget remain unchanged.
Each write requests the full remaining payload; the concurrent reader must
echo that accepted prefix before the next write adds outstanding traffic.
This bounds the synthetic loopback burst to one accepted write while retaining
the initial partial count, exact full payload and FIN/EOF assertions. It does
not qualify sustained throughput or loss recovery under aggregate bursts.
Both modes repeat five times per configuration on the same binaries. Bounded
diagnostics contain only counts, statuses and window/queue state. Outer bind,
send and receive explicitly require numeric `127.0.0.1`. This same-vendor
fixture tests API ownership, copying and progress. Independent interoperability,
dual-family traffic, deployment path behavior and egress/resource qualification
retain the separate L7 and L8 gates. Every named native case is required without skips. Individual OS-specific
probes and qualification differences are listed explicitly below.

All observers and injected objects live in separate audited test-consumer
archives. The production SDK still has exactly one native backend, one private
clock hook and no test runtime, allocator controls or observer symbols.

## Exact owner case mapping

All rows use the original `tests/owner/runtime.cpp` case body and appear as
`windows-contract-portable-owner-<case>`. Every case must emit a successful
`RESULT portable-owner` marker with a positive assertion count. Native hooks
compile the exact Windows runtime and owner sources in isolated consumer
objects; ordinary synchronization and threads are the real Windows backend.
ELF interposition becomes explicit test-only calls at the same boundaries.
Before namespace rewriting, the build inspects the actual COFF references:
all 20 owner calls must target their observer, with no plain or private-label
bypass. Equivalent reference checks cover packet allocation, native runtime,
tunnel orchestration, engine allocation and configuration wiping. Six positive
and ten missing/bypass controls verify that this gate accepts complete wiring
and rejects silent observer omissions. An empty generated prefix header uses
plain source labels; a generated ELF prefix uses private labels.

| Portable case | Required native assertions |
| --- | --- |
| `idle` | Idle loop/wait counts remain stable, and posting while a wait is held wakes and dispatches without a busy loop. |
| `routing` | Sole owner slot, off-owner denial, route/output gate rejection, accepted authenticated ingress, failed input/allocation cleanup, and pbuf release/owner affinity. |
| `timers` | Virtual monotonic samples cross the 32-bit lwIP millisecond wrap; timer delivery, expired command with no payload, and native waits preserve deadlines. |
| `producers` | Four producers submit 100 copied payloads each; every accepted payload is observed, a timer settles, and queue/byte peaks stay bounded. |
| `contention` | A real queue mutex is held on TX and RX paths; owner work reports contention, sleeps rather than spins, and retries after release without another packet notification. Idle unrelated contention does not create retries. |
| `restart` | Twenty owner generations cancel delayed commands, remove old timers and never deliver old callbacks into the next generation. |
| `failure` | Exceptions in ordinary commands and timer callbacks settle the owner as exhausted and retain actor affinity. |
| `bounds` | Separate 600-byte and two-command limits: a second 400-byte command is refused while an empty command still fits; copied payload and exact peak counters survive source mutation. |
| `fairness` | A due timer fires while command and packet producers remain active; both command and packet work progress in bounded turns. This is the original short functional probe, not the later stress qualification. |
| `clock-failure` | Native Clock sample failures during startup and a live owner turn map to system error, cancel queued work and preserve cleanup. |
| `admission` | Move-only policy preparation/commit and quoted-error freshness; failed output copying, transmit gate pressure and full TX queues never publish inbound permission or replace prior quote metadata. |
| `ordering` | Twelve held FIFO rounds, ready jobs passing a deferred job, and exact cancellation ordering for deferred work at stop. |
| `timer-bounds` | Zero and above-maximum intervals are rejected, maximum valid interval is accepted, and a nearer timer wakes despite a later timer. |

## Exact packet case mapping

All six original `tests/owner/packets.cpp` cases run as
`windows-contract-portable-packets-<case>`, with successful per-case markers,
positive assertion counts and zero outstanding tracked C/C++ owners.

| Portable case | Required native assertions |
| --- | --- |
| `chains` | Borrowed split pbuf ownership, exact copied bytes/headroom, oversized/malformed/denied chain cleanup, move/reset/self-copy semantics. |
| `queues` | TX/RX packet and byte pressure, wake counts, independent byte limit, 100 cursor wraps without new allocations, invalid batch prevalidation, short-buffer consumption, denied receive and purge counters. |
| `allocation` | All six C++ initialization allocations, C bridge allocation, both Packet copy allocations, unchanged live-owner baseline and duplicate initialization rejection. |
| `close` | An empty read is observed at native wait, close wakes it, enqueue/dequeue paused before a real queue lock cannot publish late bytes, full rings purge, and an injected native wait error is terminal without another wait. |
| `contention` | A worker holds the actual native queue lock; output and receive complete before release with pressure and no policy admission. Refused output never permits the inbound flow. |
| `batches` | Three borrowed input buffers are copied in order, reused caller storage is harmless, and a partially full ring admits only the valid prefix with exact one-packet pressure/drop accounting. |

Linux's extra synthetic `Mutex::try_lock` status-error probe inside
`contention` is intentionally ELF-specific: native SRW try-acquire reports
success/busy and has no status-error channel. The native case executes its
real lock-contention assertions, and native wait-error propagation is tested
separately by `close`. Neither statement claims that this Linux-only subprobe
ran on Windows. The packet clock uses the actual Windows runtime; owner clock
wrap/failure cases substitute samples at the Clock boundary, not the process
or standard-library clock.

## Lifecycle and teardown mapping

The ordinary lifecycle executable links the original SDK. The separate
teardown executable compiles the exact tunnel orchestration source with empty
private adapters observing the same Owner/Engine/Event/Clock method boundaries
used by ELF wrappers. It keeps the actual C API, engine workers, Windows
runtime and key snapshot. Its injected objects never enter the delivered SDK.
All twelve teardown cases run in inline and worker modes, require individual
`RESULT teardown` markers, and require a wiped snapshot plus immediate reopen.

| Portable group/case | Native coverage and stated limit |
| --- | --- |
| lifecycle `handshake`, `psk`, worker variants | `lifecycle`/`psk` prove real authentication, byte counters, copied keys, sticky cancellation, historical status and repeat close. |
| lifecycle `wrong-key`, `silent` | Separate wrong-key and correct-key silent peer modes publish no authenticated bytes; UDP/TCP calls retain bounded deadlines and cleared outputs. Silent mode discards only validated loopback input in the test peer before engine delivery. |
| lifecycle `layout`, `concurrent` | Seven status layout/version controls, null outputs, static IPv6 owner initialization and eight simultaneous opens with exactly one winner, plus two simultaneous closes. IPv6 traffic is not claimed. |
| lifecycle `failure-1` through `failure-7` | Native C++ acquisition walks and C bridge/device/key/live-up faults verify unpublished handles and immediate reopen. ELF eventfd/socket/pthread-create fault positions are OS instrumentation, not identical native fault sites. Native runtime API failures also retain their separate Windows platform tests. |
| teardown `cycles`, `concurrent-close` | Native 25 warmed cycles restore exact process handle counts and wipe owned keys; native concurrent close and stale stream/datagram generations retain isolation. The portable 1,000/100 repetition counts belong to extended lifecycle/stress coverage and are not claimed here. |
| teardown `readiness` | Failed final owner readiness publishes no handle and permits immediate recovery. |
| teardown `gate`, `gate-wait`, `gate-signal`, `gate-clock` | A held real engine submit prevents close completion; gate wait/signal/clock faults retain quiescence and the exact terminal mapping; an old-generation transmit callback is rejected before entering the new engine. |
| teardown `delayed` | The original C TUN proxy holds a callback after cancellation; close waits for its return/join and keeps the process slot busy until release. |
| teardown `stack`, `suspend` | The original C driver seeds active, bound, listening and time-wait PCBs; all lists are purged before reopen. A separate 60-day owner clock gap is observed, cancellation settles, and old timers cannot reach the next generation. |
| teardown `self` | Public close/cancel from the owner callback are rejected before self-join; a control-thread close succeeds. |
| teardown `loss`, `late-loss` | Injected Engine status and post-real-join stop results verify terminal cause retention through cancel/close, key wipe and reopen. This tests orchestration at the Engine boundary; it does not claim a native socket-disappearance or final-receive fault was injected. |
| teardown `cleanup-pressure` | Close succeeds while all new C++ allocations are denied, then wiped snapshot and reopen are checked. It does not claim Linux vendor calloc cleanup positions or vendor peer/device wipe registries were reproduced. |
| teardown `failed-peer-queue`, `failed-peer-timer` | Native startup allocation walks and post-device-up rollback settle workers and release the slot. Exact vendor queue/pthread failure hooks and byte-for-byte peer/device secret registries remain Linux instrumentation; owned API key snapshots are inspected natively. |
| lifecycle/teardown `join-control` | Native thread-handle waits, held callback assertions and exact handle restoration provide direct native settlement evidence. The `/proc`/pthread registry and its deliberately missing-join negative control remain Linux instrumentation. |
| teardown `patch-integrity` | Linux vendor teardown patch verification remains platform-specific; the Windows source/import/final-archive controls and pinned dependency manifest remain separate gates. |

Unpaced aggregate bursts in the earlier fixture produced a deadline failure
with 19,104 of 20,000 bytes received; the precise host drop/delay point was not
established. The accepted-prefix credit fixture subsequently passed both
configurations and all 20 same-binary progress repeats. This establishes
the bounded functional fixture only. Sustained burst throughput, arbitrary
reordering/loss and independent peers retain later qualification gates.

Retained stream/datagram generation checks stop the original synthetic peer
after closing the original tunnel, then use an independent Fixture with new
client/server identities and a fresh peer process. The old handle remains
alive while its rejected operation and a successful authenticated UDP echo on
the replacement tunnel are both asserted. This isolates handle generation
semantics from prior peer handshake/session timing; it does not qualify rapid
reconnection to the same peer session. All original UDP timeouts, exact payload
and source assertions remain. UDP diagnostics contain only operation statuses,
byte counts, match flags and tunnel authentication/terminal counters.
