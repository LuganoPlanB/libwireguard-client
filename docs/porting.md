# Porting and internal architecture

Native Linux tests run on x86_64 with glibc. For static cross-compilation,
use the [dyne.org/musl SDK](https://dyne.org/musl) and
[select the target ABI](sdk.md#dyneorgmusl-sdk). To integrate an app, start with
[the public API](api.md). To add a platform, start with the
[runtime contract](#portable-runtime-contract) and [platform tests](#local-interface-runtime-and-boundary-checks).

The experimental Windows x64 backend is built and tested natively with MSVC.
Its SDK uses static CRT and a flattened COFF archive; Windows system DLLs
remain necessary. See [installation and linkage](sdk.md#windows-x64-sdk).
Keep Debug and Release prefixes separate. Native runtime, UDP, lifecycle,
independent-peer, resource and observer tests cover their recorded candidates;
relocated-consumer qualification remains a separate packaging gate. The audit
and dependency release blockers still apply.

Keep OS calls in the backend and upstream C types in private adapters.
The common C++20 code decides which addresses a flow may reach. A new
backend must enforce the same policy and offer no direct network path.

## Source dependencies

An arrow points to a private dependency. The diagram shows interfaces,
not thread scheduling.

```mermaid
flowchart TD
  api[Public C API] --> tunnel[tunnel: orchestration]
  api --> config[config: validation and bounded snapshot]
  api --> boundary[portable exception and output guards]
  tunnel --> config
  tunnel --> policy[policy: address and route decisions]
  tunnel --> owner[owner: stack command facade]
  tunnel --> engine[engine: device facade]
  owner --> packet[packet: owned counted bytes]
  engine --> packet
  config --> types[types: addresses, deadlines, status, IDs]
  config --> validation[private config backend interface]
  validation -. implementation only .-> sodium_validation[isolated validation and wipe adapter]
  sodium_validation --> sodium[locked libsodium]
  policy --> types
  packet --> types
  owner -. implementation only .-> stack[lwIP owner, packet, stream, datagram, resolver]
  engine -. implementation only .-> bridge[C noisetun bridge and bind glue]
  owner -. implementation only .-> platform[private platform runtime]
  bridge --> platform
  stack --> lwip[lwIP C sources]
  bridge --> nt[noisetun C sources]
  nt --> sodium
  platform --> linux[Linux backend]
```

Keep the include graph acyclic. Value types sit at the bottom. Configuration
and policy use values only. Neither needs a clock, a socket or vendor headers.

- `src/config.hpp` owns the validated snapshot. `internal/config.hpp` borrows
  its fields, including keys. Only `internal/config_backend.cpp` uses sodium
  internals for validation. Recheck [validation and key handling](api.md#validation-and-owned-configuration)
  on every upgrade.
- The tunnel owns the engine, stack owner, callback contexts and transmit
  gate. The engine and owner exchange packets through callbacks. Neither
  includes the other. The runtime cannot call back into orchestration.
- Keep noisetun behind the engine's C bridge. The pinned `wireguard.h`
  cannot compile as strict C++20. Use opaque handles, counted bytes and
  C callbacks as in `cmake/probes/probe_bridge.{c,h}`. Exclude upstream
  standard bind, OS TUN, UAPI and descriptor cancellation adapters.
- Keep lwIP types and allocations on the stack side. Never expose a PCB,
  pbuf, netif, vendor allocator or OS handle in the public API.

## Data, threads and lifetime

| Owner | Responsibility | Lifetime |
| --- | --- | --- |
| Caller | Supplies valid input and output buffers | Borrowed for the call. Join users before release. |
| Tunnel | Owns configuration, engine, stack owner and transmit gate | Keep the snapshot through both joins. Never move a running object. |
| Stack worker | Owns lwIP objects, timers, flow permissions and queues | Copy caller data. Retire callbacks before freeing their contexts. |
| Engine workers | Deliver authenticated packets to bounded ingress | Never call lwIP or app code. Keep ingress alive through engine join. |
| Platform backend | Owns native resources | Keep OS types and native errors private. Cancel and join before destruction. |

Each packet has one owner. Moving or destroying it invalidates borrowed
spans. Submit and receive consume it even on rejection. Bound queues by
both packet count and bytes.

## Operation traces and deny points

1. **Open.** Validate and copy configuration. Start the owner with transmission
   disabled. Check the pinned UDP bind, install callbacks and start the device
   and workers. Only then enable transmission and publish the handle. On
   failure, unwind acquired resources in reverse order.
2. **Send.** Check the family and routes before allocating a flow. Send raw
   IP from lwIP through the transmit gate and engine queue. The connected
   UDP backend can send only to the configured peer.
3. **Resolve.** Send a bounded DNS query over inner UDP to the configured
   resolver. Recheck the returned addresses. Never call host DNS.
4. **Receive.** Check the outer source, authentication and AllowedIPs.
   Queue the inner packet for the owner. Drop malformed, unsolicited,
   excluded or excess traffic.
5. **Cancel.** Wake waiters for the affected flow or tunnel. Keep the
   callback contexts alive. Leave unrelated sockets alone.
6. **Close.** Stop new calls, cancel flows and settle admitted calls. Drain
   the transmit gate before stopping the engine. Join engine workers before
   removing ingress. Clean up the stack on its owner thread and join it.
   Never close the device from a callback, worker or locked queue.

```mermaid
sequenceDiagram
  participant T as Tunnel control
  participant G as Tunnel transmit gate
  participant O as Owner worker and ingress
  participant E as Engine workers
  T->>T: Close caller admission and settle active calls
  T->>G: Close transmit admission and wait for submits
  G-->>T: All admitted Engine::submit calls returned
  O->>G: Late timer or queued transmit
  G-->>O: Closed; consume packet; no engine entry
  T->>E: Stop: cancel, join, close device
  E->>O: Final bounded receive callbacks; ingress alive
  E-->>T: Joined; no more receive callbacks
  T->>O: Stop: release lwIP objects, join
  O-->>T: Joined; no more transmit callbacks
  T->>T: Destroy gate and callback contexts
```

## Vendor platform exceptions at the locked pin

At noisetun `ce8beedaca9533f500501e3037c7e74c171f74bb`,
`src/device/wg_device.c:368-382` ignores negative bind-open results.
Open and check the transport before calling `wg_device_up`. Supply both
cancellation callbacks. Bind and TUN cancellation precede their worker
joins (lines 550–594 and 1011–1045). Wake waiters without freeing storage.
Clear the pointer after `wg_device_close`, which frees the handle.

Vendor C retains pthread locks/threads/condition variables, monotonic and wall
clocks, Linux futex worker waits and eventfd SPSC wakeups, CPU topology/affinity,
environment selection, C atomics and aligned allocations. These do not become
portable merely because our backend has an opaque socket. Keep vendor platform
files and any future patches isolated from common C++20 objects. No vendor
patch was needed by the accepted native probes. A different target needs
reviewed worker/timer/endpoint adaptation before native qualification; there is
no verified universal patch yet. Never change cryptographic algorithms or
weaken protocol checks to port the engine. Maintain the advisory and source
exclusion blocks in `docs/dependencies.md`.

## Future target qualification

| Future system | Port strategy and required evidence |
| --- | --- |
| Windows x64 | Experimental native MSVC backend, static CRT and private vendor workers/endpoint adaptation. Preserve native cancellation, resource, independent-peer and egress gates for each candidate; see the Windows SDK guide. |
| macOS / iOS | Possible shared POSIX backend; separate Apple lifecycle, suspend/resume and packaging tests, plus native peer and leak evidence for each target. |
| Android | NDK build and optional JNI wrapper outside the core; permissions and lifecycle tests, native peer/leak evidence and ARM64 qualification. |

On every new system recheck dependency support, ARM64 alignment, endian
conversions, thread/memory budgets, network permissions, suspend/resume and
network changes. Language bindings, credential storage and application lifecycle
notifications remain outside the core. Reuse interface/runtime contract cases,
then run native independent-peer and leak tests; a cross compile or fake backend
alone grants no support claim. Do not add platform stubs, SDK requirements or
mobile build targets in this phase.

## Portable runtime contract

`src/internal/runtime.hpp` is a private C++20 interface under `wgc::platform`.
It has no native handles, OS headers, vendor types, generic host connection,
hostname resolver or application-supplied transport callback. The sole thread
entry callback is an internal worker function, not a transport extension point.
Clock, thread, mutex, event, cancellation and connected UDP owners are opaque,
move-only RAII objects. `Lock` is a move-only scoped mutex guard. Native errors
are translated to `Status`; native resource values and error numbers stay in
the backend. Linux UDP and the in-memory backend exercise the shared UDP
argument/ownership case; native loopback and fault cases cover socket behavior.

| Primitive | Contract |
| --- | --- |
| Clock | All initialized clocks use the same backend monotonic epoch, in unsigned nanoseconds. An empty clock clears output and returns closed. `Deadline` is absolute: zero expires immediately; UINT64_MAX is the largest finite deadline. Construct deadlines with checked/saturating arithmetic. Backend waits round sub-resolution durations upward and never time out early; after interruption they recompute remaining duration from the original absolute deadline. |
| Wall time | Separate Unix seconds plus normalized nanoseconds in [0, 1000000000), only for protocol timestamps. Wall time changes do not move deadlines. No conversion of wall time to a monotonic deadline. |
| Thread | Start publishes one joinable worker only after successful creation; null entry or a second start is invalid. The context outlives join. Entry exceptions are caught at the worker boundary; join reports system_error after joining and clearing the owner. Empty/repeated join succeeds. Self-join is invalid; destruction on the worker itself is forbidden. Cancel/release all waits before a joining destructor or move assignment. |
| Mutex and Lock | Nonrecursive, exclusive, acquire/release visibility. Initialize before use; recursive blocking acquisition returns invalid_argument. `try_lock`/`Lock::try_acquire` makes one nonwaiting attempt and returns exhausted if busy, including self-owned. A held Lock unlocks on scope exit and moves only on its owning thread. Unlock requires the owning thread. Destroy/move a mutex only when unlocked and no waiters exist. A Lock must be destroyed before its mutex. |
| Event | One waiter per event; one coalescing pending bit with auto-reset on successful wait. Signal-before-wait persists. Repeat signals need not count separately. Cancellation wins over pending signal, which wins over expired deadline. Spurious wakeups are hidden. Signal and cancellation predicate updates synchronize with wait registration so no wake can be lost. |
| Cancellation | Sticky, idempotent request; wakes every associated event/UDP wait. May be requested before or during a wait. No reset; replace the owner only after all users join. Cancellation object outlives every wait using it. |
| UDP | Open binds one numeric immutable peer; a second open cannot rebind it. Validate nonzero port, known family, nonzero address and zero IPv4 tail. One receiver and one sender may run concurrently; multiple senders serialize above this boundary. Send has no destination parameter, never retains a borrowed span and accepts a complete datagram or returns an error. Empty or over-65507-byte datagrams are invalid. No partial success or host fallback. Backpressure returns exhausted; send does not block indefinitely. |
| UDP receive | Cancellation has priority over readiness, then complete datagram readiness over expiry. Off-peer datagrams are ignored. Empty, over-limit or native-truncated incoming datagrams are consumed/discarded with invalid_datagram. Invalid call arguments and native EINVAL return invalid_argument, which is a failed call rather than a consumed-frame result. Empty destination buffer is invalid. A short buffer consumes/discards the entire datagram, leaves output bytes unchanged, returns buffer_too_small and reports required length. Success reports complete length; every other error reports zero. Close is idempotent, after callers cancel and join all receiver/sender operations. No span is retained. |

Default/moved-from owners are empty and harmless to destroy; operations requiring
an initialized owner return closed. Duplicate initialize/open returns
invalid_argument and preserves the existing owner. Initialization failure publishes
no usable partial state and unwinds acquired resources in reverse order. A
failed owner may be initialized again. Move/destroy requires quiescence: never
move an owner while another thread uses it or while a worker captures its address.
The immutable-peer guarantee covers an open lifetime; explicit close followed by
a new open is a new resource, controlled by tunnel lifecycle.

Error translation: invalid call lengths/arguments become invalid_argument, allocation
or transient queue/socket pressure becomes exhausted, explicit cancellation
becomes cancelled, deadline expiry becomes timed_out, denied permissions become
denied, and other native failures become system_error. A short native datagram
send is system_error, never partial success. Backend interruptions are retried
without resetting absolute deadlines. All routine paths return statuses;
allocation exceptions map to exhausted and other unexpected exceptions are
contained as system_error before crossing a worker or C callback boundary.

Lock order is lifecycle admission → transmit gate → queue → backend resource.
Prefer holding only one lock. Never call adapters/callbacks, wait on an event or
UDP operation, or join while holding admission, transmit or queue locks. The
transmit close-and-wait releases its own lock while waiting for admitted submits.
Shutdown first prevents new work, requests cancellation/wakes blocked operations,
joins threads, then closes UDP and destroys events/locks/cancellation/clocks in
reverse acquisition order. Partial startup follows that order for acquired objects only.

## Testing with the in-memory backend

The fake backend exists only in `tests/platform/fake_runtime.cpp`, built as
`wgc_test_fake_runtime` inside `if(BUILD_TESTING)`. A private compile definition
is required by that source. It is not in `src/`, installed, or selected by a
runtime option, environment variable or production-facing factory. Production
callers cannot select it. The production `wireguard-client` source graph excludes
this test target and its controls; its actual archive runs the production hook.

The fake uses a bounded registry of 16 socket owners and a separate scripted
ingress queue per open lifetime (16 entries, datagram limit plus one byte for
malformed-length injection). Explicit test-only injection names the target Udp
owner. Closing purges its queue; reopening starts empty, and move transfers the
queue/registration while discarding any old destination lifetime. It uses copied
send/receive data, independent
virtual monotonic and wall clocks, coalesced wake state, sticky cancellation and
resource-step failure injection. Its real standard C++ threads/condition variable
exercise registration and cancellation races; virtual time advances only when
the test requests it. Harness registration observation has its own condition
variable, separate from functional event/UDP wakeups, so registering two waiters
cannot make them repeatedly wake each other. Registration waits have a two-second real bound.
Each held operation has a scope cleanup that releases/cancels before joining,
including assertion failure; every case verifies zero owners and waiters remain.

Run the six shared cases in `shared_contract.cpp` on each backend. They
cover clocks, join and exception handling, scoped locks, early wake and
cancel signals, and invalid UDP arguments. The twelve fake-specific cases
add virtual time, contention, filtering, truncation, isolation and seven
acquisition failures. Reproduce these conditions with native fixtures too.

The fake archive must have no network or direct syscall imports. Test
wrappers count attempted calls and block them before libc. A positive control
must intercept one socket call. Use [guest tests](verification.md) to observe
the actual application.

## Build boundary rules

`cmake/Portability.cmake` is shared build policy. The standalone platform project
and top-level static-core projects use it, register their complete explicit
source/header lists, and call the checks after composing
targets. Never obtain a build source list with a directory glob. The checker's
directory walk detects additions missing from those explicit lists, including
private headers; it does not select objects to compile.

| Rule | Current enforcement |
| --- | --- |
| Target selection | `wgc_select_backend` uses `CMAKE_SYSTEM_NAME`, `CMAKE_SYSTEM_PROCESSOR` and target pointer size, never `CMAKE_HOST_*`. Native Linux builds require x86_64 LP64. Cross-builds with the [dyne.org/musl SDK](https://dyne.org/musl) also check both compiler triples. A compiler try-compile verifies Linux and target macros, pointer/long widths, little-endian values and native aggregate size/alignment. Packing changes fail even if metadata still says x86_64. Cache identity includes module bytes, compiler, target, sysroot and per-configuration flags. |
| Portable C++ objects | `wgc_common_objects` and `wgc_vendor_adapter_objects` create explicit object targets. First-party targets have private `cxx_std_20`, exact C++20 with extensions disabled, and strict diagnostics. Config/policy/orchestration use common interfaces; vendor adapters may include vendor headers, but not native headers or services directly. |
| Vendor and bridge C | `wgc_vendor_c_objects` retains C17 for the selected noisetun/lwIP source lists; vendor flags remain target-local. `wgc_vendor_bridge_objects` keeps narrow first-party bridges in C17 while checking their direct includes and imports as portable adapters. Keep sodium's independent upstream-configured GNU23 build and CPU dispatch unchanged; do not apply this C17 rule to its source. |
| Selected backend | `wgc_platform_objects` selects Linux by target identity and keeps native definitions private. `wgc_test_backend` requires BUILD_TESTING and tags a separately linked test target; it cannot satisfy `wgc_require_production_backend`. The platform harness explicitly lists the Linux runtime source; no other-OS stub is supplied. |
| Exactly one implementation | The production archive calls `wgc_require_production_backend`. Explicit link-graph checks cover direct/transitive targets, LINK_ONLY dependencies and direct TARGET_OBJECTS use. Two native objects, native plus fake, missing backend and test-only production binding are errors. Conditional link/object expressions outside these supported forms fail closed; choose the backend at configure time from the target system. CMake compatible-interface metadata provides an additional guard. |
| Private build settings | The final boundary check rejects interface include directories, defines, options or compile features on implementation targets. Native SDK paths/switches and vendor settings belong in PRIVATE target properties. The C ABI will supply its own separate installed header usage requirements. |

Call `wgc_add_boundary_checks` last after declaring/linking implementation targets,
with every owned source root. It checks all common/adapter object targets made by
these factories automatically; the optional COMMON_OBJECTS list adds custom
portable object targets. It registers portability-labelled CTest checks and also
runs source registration/include checks at configure time. Keep every additional
source/header explicitly registered under COMMON, ADAPTER, VENDOR, BACKEND,
DEPENDENCY_PORT or TEST. VENDOR is for reviewed upstream C; isolated dependency
port patches use DEPENDENCY_PORT. Neither role authorizes native dependencies in
common or portable adapter code. Test wrappers and fixtures remain TEST sources.

Source checks reject direct POSIX/Windows headers, nonliteral or split includes,
native/architecture/compiler conditionals, known native resource types and
compiler extensions in portable code. Common angle includes use an explicit
portable standard-header allowlist; quoted includes must resolve to registered
common files. Vendor adapter includes remain separate. This is a conservative
lexical check plus compiler/import evidence, not a complete C++ parser or an
arbitrary-code confinement mechanism. Standard-library transitive platform work
and reviewed upstream vendor platform dependencies are not direct core includes.

`CheckImports.cmake` examines every portable object's actual undefined symbols
for Windows, POSIX synchronization/time/I/O and host socket/resolver calls.
`CheckCommands.cmake` reads the generated compile database, requires every unit
to be registered and every registered compiled unit to appear, verifies exact
`-std=c++20` / `-std=c17`, rejects language overrides (`-x`, `/Tc`, `/Tp`) and
native/vendor definitions leaking into common compile commands. It checks actual
generated commands in addition to CMake properties. Use Ninja with compile
database export for this phase.

Attach `wgc_add_production_archive_check` to the static target. It checks
backend selection and rejects fake objects, controls and network wrappers.
Source and backend checks also run with testing disabled.

The 27 fixtures exercise target and ABI mismatches, private settings,
language modes, forbidden includes and imports, missing registrations,
backend selection and contaminated archives. Each negative case must fail
at the expected phase with the expected diagnostic. Look in `boundary-*`
under the build directory for commands and logs.

## Local interface, runtime and boundary checks

```sh
cmake -S tests/platform -B /absolute/scratch/platform-debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build /absolute/scratch/platform-debug --verbose
ctest --test-dir /absolute/scratch/platform-debug --output-on-failure \
  --no-tests=error -L portability
```

Repeat in a separate Release directory and with Clang. The standalone
project checks headers in isolation, import boundaries, shared contracts
and both backends. Run the top-level suite separately for the full tunnel.

## Linux runtime primitives

`src/platform/linux/runtime.cpp` uses `pthread_create`/`pthread_join` and
error-checking pthread mutexes, linked privately through `Threads::Threads`.
Worker exceptions become `system_error` after join. Move assignment joins the
old worker first; the caller must cancel all its waits before assignment or
destruction. No asynchronous pthread cancellation or process signal change is
used. Clock readings use `CLOCK_MONOTONIC`; protocol wall readings separately
use `CLOCK_REALTIME`.

Events and cancellation each own a nonblocking, close-on-exec eventfd. An
eventfd read drains accumulated wakes; an atomic pending bit supplies C++
acquire/release publication and preserves one coalesced notification.
Cancellation publishes a sticky atomic flag and leaves
its wake descriptor readable, so every associated poll waiter wakes without a
registration list or lost registration race. Events poll their own descriptor
and the cancellation descriptor. Every readiness, spurious wake, timeout or
EINTR rechecks cancellation, pending signal and the original absolute deadline.
Poll durations round upward to milliseconds and cap at `INT_MAX`; larger
deadlines are handled in successive intervals. Descriptor guards treat zero as
owned and never retry Linux close after EINTR, avoiding descriptor-reuse races.

Initialization builds a private candidate and publishes only after acquisition
succeeds. Descriptor and allocation pressure map to `exhausted`, permissions to
`denied`, invalid operations to `invalid_argument`, and other native failures to
`system_error`. Partial state is released before returning and initialization
may be retried. Cleanup requires quiescence and follows cancel → join → destroy
event/cancellation/lock/clock; it never closes an application-owned descriptor.
Vendor pthread, futex, timer and eventfd assumptions stay inside the adapter.

Run `ctest --test-dir /absolute/scratch/platform-debug --output-on-failure --no-tests=error -L linux-port`
to check native clocks, threads, locks and cancellation. The tests interrupt
poll, reuse descriptor zero and inject startup failures. Verify that retries
keep their original deadline and restore the descriptor count.

## Linux shutdown tests

The same `linux-port` CTest label also runs three cases from the test-only
`linux_shutdown` executable. They use the actual backend, with a linker poll
observer to make wait and race preconditions visible. All waits and gates have
two-second deadlines; CTest also bounds each case to 30 seconds. Scope cleanup
releases every held gate and requests cancellation before joining workers,
including assertion failure. Actor contexts and observation state outlive joins.

- `linux-port-shutdown-race` runs 64 notify/cancel races. Each waiter reaches
  native poll before two actor threads are held at a common start gate. Both
  actor operations finish before the observer releases the ready poll. The
  wait must report cancellation, retain the pending event for a fresh token,
  consume that signal once, and settle all three threads. Descriptor and thread
  counts return to baseline after each round. An additional injected exception
  while both actors are held proves scope cleanup releases both actors, cancels
  the waiter and joins all three before destroying their contexts.
- `linux-port-shutdown-deadline` expires eight real monotonic deadlines and
  verifies the observed clock is never earlier than the requested deadline.
- `linux-port-shutdown-cycles` creates clock, mutex, cancellation, event and
  thread owners 1000 times. Each worker reaches native poll; scope destruction
  requests cancellation before the Thread member's joining destructor, while
  wait resources are alive. All 1000 results must be cancelled and `/proc/self/fd`
  and `/proc/self/task` counts must return to the exact baseline after each cycle.

Race and cycle cases keep an independently owned, unprivileged loopback UDP
socket in the same process, exchanging a synthetic sequence value after every
cleanup (1001 exchanges in the cycle case). Test-only application code installs
a SIGUSR1 handler, snapshots every queryable signal disposition, and checks
handler pointers, flags and masks after cleanup; SIGUSR1 remains callable. The
original application disposition is restored on exit. The backend never installs
a handler. These native tests establish primitive lifetime isolation, not a
library UDP transport or an egress guarantee. The native imports probe remains
separate from application socket/signal calls in the shutdown harness.

## Private lwIP clock adapter

`src/internal/lwip_clock.*` implements only the upstream `sys_now` timer hook,
using the portable Clock interface and no native headers or services. One stack
owner initializes it before lwIP, checks its status around stack work, and stops
it after all timer work. Failures are explicit: initialization returns a Status;
an active failure latches the error and freezes the last tick until stop/restart.
The C timer hook cannot carry an error, so the owner must stop processing on a
latched failure. It never substitutes wall time. Calls are confined to that
owner and must not race with initialization or shutdown. The single stack state
is private to the library; it supplies no process hooks or application callbacks.

The top-level private dependency smoke links this adapter with the real Linux
backend and all selected noisetun/lwIP objects plus the locked static sodium.
It injects clock failures at initialization and during use, checks sticky status,
duplicate initialization, repeated stop and restart, then exercises dependency
init/cleanup. Its linker clock wrapper is test-only. See `cmake/README.md` for
the offline build recipe and single-archive, symbol-isolation and consumer audits.

## Pure inner policy

`src/policy.cpp` checks normalized prefixes and exact local sources without
I/O. Apply the [same address rules](api.md#inner-address-policy) before
creating flows and on packet input and output. Keep outer peer permission
separate. Recheck the engine trie against the normalized snapshot on upgrades.

## Checked IP envelopes and flow admission

`src/packet_validation.*` is a portable value-only boundary, with independent
header isolation and object-import checks. `PacketPolicy` borrows the immutable
snapshot and has 256 fixed admission slots, with no heap allocation or packet
buffer retention. Only the stack owner registers, retires and validates flows;
engine workers first queue owned authenticated packets. Registration checks an
exact configured local source, nonzero ports, one family and a permitted remote.
IDs increase without reuse; exhaustion fails closed. Registration alone never
permits incoming traffic: a matching validated outbound packet is required.
Retirement clears both directions' quotation signatures before a slot is reused.
TCP's first outbound packet must be SYN without ACK/FIN/RST; bare inbound SYN
is always denied. The stack remains responsible for TCP sequence/window state,
checksums, retransmission, connection completion and generation-safe PCB lifetime.

Every envelope has a known version, exact stated IP length, bounded headers and
size no greater than the snapshot MTU. TX needs exact local source and allowed
remote destination; authenticated RX reverses those checks. Only complete TCP,
UDP and related ICMP errors are admitted. IPv4 options, reserved fragmentation
flags, MF and nonzero fragment offsets are rejected (DF is allowed). IPv6 has a
fixed 40-byte header: all extension/fragment chains and jumbograms are rejected.
UDP length must equal the complete IP payload, including the valid empty inner
datagram; IPv6 requires a nonzero UDP checksum field. TCP data offset and every
option length must fit its payload. Reserved/NS flags, urgent data, contradictory
SYN/FIN/RST flags and SYN payloads are unsupported. Full checksum verification
belongs to the real stack, not this structural admission layer.

Supported errors are ICMPv4 destination unreachable (type 3, codes 0–15), time
exceeded (11, 0–1) and parameter problem (12, 0–2); ICMPv6 destination unreachable
(1, 0–6), packet too big (2, 0), time exceeded (3, 0–1) and parameter problem
(4, 0–2). The outer error still passes address policy. Its quote must contain a
same-family supported IP header and at least eight TCP/UDP bytes, identify a live
flow in the opposite direction, and match the declared length and first eight
transport bytes of that direction's most recently validated packet. Truncated
quotes are allowed after those bytes; nested errors, extensions, unmatched
signatures and retired flows are rejected. Outbound errors additionally target
that flow's remote address. Other ICMP messages (including echo, redirects and
neighbor discovery) are unsupported. No errors are synthesized here.

Signature matching identifies metadata, not packet freshness or payload identity.
Distinct packets with the same tuple, declared length and first eight transport
bytes are indistinguishable; an older quotation with identical metadata may pass.
Flow retirement clears metadata, and a reopened tuple permits no RX before new TX.
WireGuard replay checks and TCP sequence/checksum validation remain in their
respective layers; UDP tuple permission does not prove message freshness.

Diagnostics keep saturating counts and drop reasons only. The policy tests
exercise both directions and families, MTU edges, related errors and 32,000
deterministic length mutations on exact-sized buffers, including ASan/UBSan.

## Connected Linux outer UDP and engine bind

`src/platform/linux/udp.cpp` owns one nonblocking, close-on-exec datagram socket
in the provisioned family, bound to an ephemeral port and connected to its
numeric peer. IPv6 uses IPV6_V6ONLY; an IPv4 peer needs no IPv6 socket. No
resolver, host TCP, socket mark or privileged tuning is used. Local port queries
return a portable integer; descriptors and system-call address construction stay
in the Linux backend. Receive uses recvmsg with MSG_TRUNC and fixed bounded
staging, publishing only a complete datagram. Short caller buffers consume the
packet, preserve caller bytes and return its required length. Empty, oversized
and native-truncated frames are discarded. Cancellation wins over readiness,
which wins over deadline expiry; interrupted poll recomputes the original
absolute deadline. Transient send pressure returns exhausted, permanent errors
return an explicit status, and a lost descriptor returns closed.

`src/bind.*` is a private engine adapter, never a public app transport. Preopen
checks socket/cancellation/mutex acquisition before device startup. Its C17
`bind_bridge.c` includes the locked vendor headers, owns an opaque wg_bind_ops_t
table and converts vendor endpoint fields to counted portable values; it makes
no network call. The C++ callback compares the destination's address, family
and port to the configured immutable peer before entering the connected socket.
Receive publishes the pinned endpoint with every vendor field and padding
initialized to zero. Receive batch size is one. The pinned engine's ordered TX
drain independently submits up to 128 datagrams. The send callback validates
the tuple and every element of that bounded request before any socket attempt,
then holds one send lock across the ordered batch and checks cancellation before
each datagram. Invalid later elements therefore emit nothing. A native failure
or cancellation can occur after earlier datagrams have left: the batch is not
atomic. Processing stops at that point and returns failure without retrying any
part of the batch. Transient pressure is ordinary UDP loss, preserves an OK bind
status and allows later independent requests. Permanent errors latch the cause
and cancel later requests. GSO stats are zero and nonzero marks are rejected.
A permanent callback failure latches status and requests sticky
cancellation. Later engine orchestration must observe that status and stop.

Receive retries only the explicit consumed-frame results `invalid_datagram` and
`buffer_too_small`. Native errors, including EINVAL from recvmsg, poll or the
deadline clock, terminate the callback, latch the cause and cancel later work.
They cannot masquerade as malformed input and cause an unbounded retry loop.
The private status enum appends the consumed-frame result without changing
existing ordinals or the public C ABI. Linux and in-memory backends implement
the same distinction. Callback tests inject EINVAL at all three native sites,
require exactly one attempt with no publication and sticky failure/cancellation,
and separately verify empty, truncated and short frames followed by valid data.

Cancel only signals the Linux wake descriptor. Engine shutdown joins all send
and receive users before its close callback releases the socket; only after
device close may the owner destroy the Bind and its callback table. Concurrent
close/destruction with an operation is forbidden. Cancelled instances cannot be
reopened by a later engine open callback: restarting requires a new owned Bind.
This avoids reusing a descriptor or callback context while a worker still holds
it. Tests repeat cancel/join/close and check descriptor counts; they never race
descriptor destruction with receive.

Run the `outer-udp` tests separately for IPv4 and IPv6. Check partial
startup, interrupted waits, blocked receive cancellation, pressure, short
sends and 100 close cycles. Exercise batches of 1, 3 and 128 datagrams.
An invalid element anywhere in the batch must prevent all sends.

Test the connected socket and adapter separately. Linux filters packets
from other sources before delivery, so use the test wrappers to exercise
the adapter's own checks. Count attempts before libc and verify receipts
at the peer. On send or receive failure, keep the descriptor until normal
close. Check that subsequent bind calls make no network attempts, shutdown
finishes within one second and descriptor counts return to baseline.

## Private Windows outer UDP probe

`src/platform/windows/udp.cpp` implements the same connected-UDP interface in
the isolated native Windows probe. Each owner balances its own Winsock 2.2
startup reference, owns a noninheritable pointer-sized socket and binds one
immutable numeric IPv4 or IPv6 peer. IPv6 uses `IPV6_V6ONLY`; mapped and
scope-dependent peers are rejected. There is no host resolver or alternate
destination. Production target selection remains separate from this probe.

The socket uses synchronous nonblocking I/O and a private manual-reset
`WSAEventSelect` readiness event. Receive copies only complete matching frames
from fixed owned staging. `WSAEMSGSIZE` is a consumed native-truncated frame;
other socket errors, including `WSAEINVAL` and connected UDP ICMP errors, are
failed calls. Cancellation is checked before native I/O and again before
publication, and wins over complete readiness, which wins over timeout.
Network event enumeration resets readiness without a check-to-wait gap, and
each native wait recomputes from the original absolute monotonic deadline.
There is no overlapped I/O, asynchronous buffer ownership or completion drain.
The owner requires cancel/join before close, then closes the socket, readiness
event and its Winsock reference. It leaves application sockets/references alone.

Run `tests/windows/udp.Tests.ps1` on Yoga in both CRT configurations. Its
normal and separately injected backends exercise send/receive limits,
source filtering, native ICMP, failure translation, staged-copy cancellation,
readiness races and gate cleanup. Reopen stress records real socket/event
handle reuse, rejects queued old data after close and restores exact warmed
handle/thread counts. These local transport checks establish neither complete
Windows SDK operation nor an application egress guarantee.

## Bounded inner packet adapter

`src/packets.*` and its narrow C17 `packets_bridge.*` implement the locked
`wg_tun_ops_t` memory interface. One engine TUN reader may block waiting for
outbound bytes; engine receive workers may concurrently write authenticated
ingress. Neither callback enters lwIP, validates mutable flow metadata, retains
vendor buffers or releases vendor allocations. The owner alone calls `output`
and `receive`, serializing those methods with its `PacketPolicy`. The snapshot,
policy and owner wake context remain alive through all callbacks and joins.

Each direction owns a fixed byte ring and 256 fixed packet-length slots. The
configured packet and byte caps are both checked before admission; production
snapshots select 256 packets and 1MiB per direction. Each ring preallocates its
configured byte cap at initialization, with no packet-path heap allocation.
Only queued payload bytes count toward its byte occupancy; fixed metadata,
runtime resources and bounded owner stack staging are separate overhead.
Move-only unique owners release both rings after workers join. `Packet::copy`
also implements the independent move-only counted-byte facade: it checks its
individual maximum before allocation, owns its copy and releases moved/rejected
storage once. It does not replace queue admission or grant an unbounded queue.

Output borrows a pbuf chain, copies exactly `tot_len` using
`pbuf_copy_partial`, then checks policy and admits a complete packet. It never
retains a pbuf reference, transfers one to a worker or frees it: the stack owner
retains the original release obligation. Output makes one portable try-lock
attempt. A busy worker lock or full ring returns counted `exhausted` pressure,
without waiting or changing policy/queue state. Owner-only lock-free atomic
rejection/contended-pressure counters need no worker lock, including malformed
output. The netif integration must map that status to lwIP pressure. Owner
dequeue uses nonwaiting try-lock attempts. Known pending RX arms a release wake
and retries once; continued contention returns `contended`, while empty RX
returns `exhausted`. See the owner wake contract below.
Queue locks cover bounded copies/metadata only; no
callback, event wait or join occurs while locked.

The engine read supplies total buffer capacity including headroom; the adapter
copies after `offset` and returns packet length excluding headroom. The engine
write supplies lengths including `offset`; the adapter subtracts it before
copying. These asymmetric conventions were checked in the locked
`wg_send.c` and `wg_receive.c` call sites as well as `wg_tun_linux.c`.
Batch size is one on read. Write validates all elements of an engine batch
(up to 128) before copying; pressure can admit a prefix and drops the remaining
suffix without retry. The pressure counter counts refused admission requests;
the dropped counter separately counts every packet in the valid batch's refused
suffix. A write with no admitted packet returns -1. Engine
storage always remains engine-owned, including dropped packets. Ingress wakes
the owner after unlocking; owner dequeue copies into bounded caller staging and
applies policy before publishing bytes. Empty dequeue returns `exhausted`.

Cancel and the vendor close callback atomically close admission, purge queued
payloads, request sticky cancellation and signal the owner. Blocked read wakes
and returns zero, including subsequent reads. Close never waits for space or a
consumer and never destroys callback state. Destroy the adapter only after
engine and owner users join. Occupancy, high-water marks and saturating pressure
or rejection counters contain no packet data. No worker holds an lwIP allocation
in this copy-based adapter, so there is no foreign-thread pbuf release to defer.
Terminal runtime failures latch their first `status`, close admission and wake
waiters. Engine orchestration must observe that status and stop; queue pressure
and policy drops remain ordinary loss. A native wait failure ends the read
without an unbounded retry or silent recovery. Owner failure paths signal
cancellation without reacquiring a worker lock; control cleanup purges any
remaining queue storage after users settle. Internal wake functions are required
to be nonwaiting and cannot call application code.

The `packet-loop` tests exercise chained pbuf copying, buffer ownership,
capacity limits and cancellation. Include both queue pressure and contention
when testing a port.

## Single raw-IP stack owner

`src/owner.cpp` implements the private owner worker, not a public transport API.
One process slot serializes the private NO_SYS stack across owner lifetimes.
The worker initializes its monotonic clock and the normal locked sodium runtime,
then initializes lwIP once. Later lifetimes reuse private stack globals and call
`sys_restart_timeouts` on the new owner before processing work. All owner-scoped
timers are removed with their exact callback/context pair before that context is
destroyed. No owner context survives in the global timeout list. Stack-internal
cyclic timers have static contexts; flow modules close their PCBs
on owner before teardown. Clock errors latch a cause and stop processing; no wall
clock or host timer fallback exists.

The owner installs one default raw IP netif with the configured IPv4 /32 and/or
static preferred IPv6 address, no gateway, Ethernet, ARP or broadcast flags.
Permitted off-subnet traffic therefore reaches
that raw point-to-point netif. Output borrows/copies the entire IP pbuf chain,
prepares policy admission and always calls `OwnerCallbacks::transmit`, including timer and
ICMP error output. That callback is the tunnel-owned transmit gate; only its
admitted engine submission may call `queue_transmit` to copy into the bounded
TUN ring. The move-only policy ticket commits its signature, reply permission
and transmitted count only after allocation and gate/queue admission succeed.
Discarded tickets leave the previous admitted signature intact. Closing the gate
rejects output without entering that ring or enabling a reply. No direct
owner-to-engine bypass exists. Only the owner works with raw IP and timers.

Commands own their counted payloads and occupy at most the configured packet
and byte limits, independently of the two packet rings. `post` consumes its
command even on refusal. A command has a token, earliest ready time and absolute
deadline; expired/cancelled completion has an empty borrowed span. Monotonic
admission sequence numbers preserve FIFO among ready jobs across vacant-slot
reuse, while future jobs are skipped. Cancellation drains all remaining jobs in
admission order. Sequence exhaustion fails closed instead of wrapping. The fixed
module handler runs only on the owner, may not wait or call application code,
and may borrow payload bytes only for that call. Exceptions latch an explicit
failure, cancel remaining commands and unwind on the worker. Timer trampolines
catch exceptions before returning through C. Sixteen owner timer slots and 64
lwIP timeout entries bound timer storage; zero-delay rescheduling and intervals
above the locked `UINT32_MAX/4` limit are rejected before entering lwIP.

Each loop drains at most sixteen ready commands and sixteen authenticated
packets, checking lwIP timeouts between turns. Input pbuf allocation/copy/free
occurs only on owner. The pinned `netif_input_fn` contract transfers the pbuf on
ERR_OK; a non-OK result leaves the owner responsible for freeing it. After work,
the owner waits for the earliest queued command readiness/deadline, lwIP
`sys_timeouts_sleeptime`, or a persistent explicit wake. The absolute clock sample
precedes that relative-sleep query, so preemption after it cannot extend an
existing deadline. There is no polling tick.

RX contention is distinct from an empty queue. When try-acquire fails with
known pending RX, the owner arms a release wake and retries acquisition to close
the release-before-arm window. Every queue guard releases its mutex before
checking/notifying that waiter, including TX readers, stats and rejected writes.
Empty RX never arms a waiter, so unrelated idle lock contention causes neither
a retry deadline nor a wake loop. This also covers a worker paused indefinitely
while retaining a queue lock: timers and commands continue on owner, and actual
release supplies the wake without another packet or caller notification.

The owner tests check thread affinity, denied packets, timer progress,
queue contention and shutdown. Test timeout handling across clock wrap
and long scheduling gaps.

## Starting and stopping the device

`lifecycle_api.cpp` and `tunnel.cpp` implement the C lifecycle with a separate
atomic process slot, an owned validated snapshot and a serialized control path.
The owner starts before the engine, with transmit admission closed. `engine.cpp`
preopens the immutable UDP bind, then `engine_bridge.c` initializes ordinary
sodium/noisetun, creates a down device and installs the key, sole peer, optional
PSK, exact AllowedIPs, pinned endpoint and keepalive before device-up. Roaming
is disabled. Owner supplies its existing memory packet table; worker RX stays
in that bounded queue and never calls lwIP. No application callback or fixture
descriptor enters production. Static IPv6-only and dual-family owner configurations
use the same startup path; the outer UDP family is independent of either inner family.

The tunnel gate counts admitted submit calls and closes/drains them before
engine teardown. Late owner output returns closed. Engine cancellation wakes
the memory TUN and UDP readers without freeing contexts; explicit close joins
engine workers/peer timers before stopping the owner. The snapshot outlives
both. Closed handles retain only their historical status and may coexist with
a newly opened generation. Status distinguishes local readiness from a handshake
observed in that generation, with no present-liveness claim; see `api.md`.
The immutable snapshot now belongs to the serialized tunnel control state.
Close destroys it exactly once after joins even on a terminal error, before
releasing the process slot; concurrent close calls never race its wipe.

The narrow C bridge has additional coupling to the locked engine's private
device/peer structures. This is defensive lifecycle glue, not a crypto change:
`up_locked` at this pin ignores pthread creation failures. After up the bridge
requires every mandatory worker and the complete selected RTC pipeline. An RTC
thread failure also leaves an initialized SPSC queue outside the pin's counted
worker range; the bridge destroys that unstarted queue before normal shutdown.
No running worker can refer to it. Native fault tests reproduce the former
eventfd leak and require exact fd/thread baselines after each failure and retry.
Review these fields, initialization and ownership assumptions on every pin update.

Shutdown first cancels TUN/bind, then calls down to join users and stop peer
timers, wipes the vendor-owned static private key, PSK and precomputed shared
secret, and calls the normal engine close to clear pending handshakes/keypairs
and release vendor resources. Temporary bridge key copies and status structs
use sodium_memzero on every path. No key or packet data enters diagnostics.

The `lifecycle` tests use a separate loopback peer and disposable keys.
Check inline and worker handshakes, optional PSK, wrong keys, silence,
concurrent opens, status layout and startup faults. Use [the independent
peer](peer.md) to test interoperability.

## TCP ownership and shutdown

The numeric TCP adapter `src/stream.cpp` owns every PCB operation and callback
on the stack owner. Its portable `stream.hpp` exposes only counted borrowed
buffers, absolute deadlines and retained private storage. The C entries in
`stream_api.cpp` retain the tunnel reference through flow release; close detaches
callbacks, aborts PCBs and retires packet permissions before destroying owner
state. Error callbacks clear the already freed PCB. Read/write/dial waiters use
separate events and sticky terminal state.

### Deadlines and cancellation

Count admitted calls through result publication. Signal completion before
the final decrement so close cannot destroy the event during notification.
Check the original deadline in the connected callback. Expiry, cancellation
and publication compete for one atomic outcome. A canceled or expired dial
must return NULL.

Use nonblocking queue locks and retry after at most one millisecond, capped
by the original deadline. Commit byte ownership atomically. Never let a
timed-out write succeed later. Signal only the affected direction on progress
and both on terminal failure. A released terminal slot is reusable once the
owner detaches its PCB and retires its permissions. Retained handles still
count against the [per-generation limits](limits.md).

### Flow control

Use PBUF_RAM for TX and the fixed PBUF_POOL for RX. Otherwise 32 busy
writers can exhaust the 64 KiB heap and block the ACKs needed for progress.
Submit only what fits in lwIP's send space. Retry ERR_MEM on sent or poll
callbacks. Credit only bytes the application consumes.

Run the `streams` tests with simultaneous connections, 32 writers under
pressure, reordering, held locks and short deadlines. The fairness case
fills the effective 10,880-byte window of a stalled reader and requires
an independent 64 KiB probe to finish within eight seconds. Verify exact
payload and credit counts and free each refused pbuf once. With
`TCP_QUEUE_OOSEQ=0`, out-of-order data needs retransmission.

### FIN and PCB lifetime

Queue FIN after accepted writes and after draining prior refused data.
An admitted half-close survives timeout. While the receive queue is busy,
keep closing payload in a bounded owner-held chain. A FIN ACK can retire
the PCB before lwIP retries refused data. Delay EOF until the chain reaches
the receive ring and drains. Never credit those bytes prematurely.

LAST_ACK retirement reports ERR_CLSD. Clear the freed PCB token and keep
buffered data and orderly EOF. Validate a PCB address and callback argument
against the live active or TIME_WAIT lists before later access. New and
bound CLOSED PCBs have no timer. Detach TIME_WAIT callbacks and retain
the argument only as an identity marker. Remove the PCB before releasing
state. Test timer expiry before the next owner pass and dial again while
the old handle still reports EOF.

### Draining the transmit gate

Transmit admission and its active count share one atomic word. Submit makes
one CAS attempt and uses the packet ring's try-lock path, without a blocking
gate mutex. Close atomically shuts admission, then waits for admitted submits.
Completion decrements without acquiring another lock. Ten-millisecond bounded
event waits recheck the count even if a signal fails. On event/clock failure,
control joins the sole owner producer early, retaining its packet adapter and
all callback contexts through engine join. This exceptional join order makes
quiescence independent of the failed drain primitive. Normal order remains
gate drain, engine stop/join, owner stop/join. Control operations reject owner-
thread self-close/cancel before acquiring their mutex. No app callback exists.

Before removing its netif the owner aborts active, time-wait and bound TCP PCBs
and closes listen PCBs on the owner thread. Owner-specific timeout/context pairs
are removed. Static lwIP cyclic timers have no generation-owned context and
are rebased by sys_restart_timeouts after one-time lwIP initialization. UDP
contexts detach callbacks, remove PCBs and retire packet permissions before
netif removal. The library resolver uses connected UDP. lwIP DNS stays disabled.

The exact noisetun peer/device release sites receive a small lifetime patch
from `cmake/ports/noisetun/SecureTeardown.cmake`. It verifies both original file
hashes and inserts upstream wg_secure_zero immediately before both partial and
normal peer/device frees, including failed peer construction before the adapter
receives a handle. It changes no crypto operation, protocol or input archive.
The patch-integrity test checks four sites and rejects altered input. Upgrade
the hash-bound patch deliberately with the dependency review, never by bypass.

At this pin remove_all_peers discards peer references when its close-time
calloc fails. The bridge downs the device then removes its sole peer with a
stack public-key copy, avoiding that allocation before device close. A native
regression first reproduced eight retained allocations and five peer timer
threads; the corrected same-fault run must restore the exact allocation/thread
baseline and open/close a new generation under the same cleanup pressure.

The native teardown test checks 1,000 open/double-close cycles with
fd, thread, tracked queue/pool allocation and secret-wipe baselines; 100 paired
concurrent closes; partial staged-queue and timer failures; gate signal/wait
failures during an observed held submit; a held canceled TUN callback that
prevents slot reuse until join; old-handle/callback isolation; owner readiness
failure; permanent live-bind loss; seeded PCB cleanup; and a simulated 60-day
monotonic suspend gap followed by explicit cancellation and fresh open. Every
held test operation has a bounded release/join cleanup. These native local
checks do not qualify another OS, standalone interoperability or egress safety.

## Connected inner UDP ownership

`src/datagram.hpp` is a portable interface with independent header compilation,
including the testing-OFF platform build. `datagram_api.cpp` uses the common
C boundary and counted tunnel-call admission. Only `datagram.cpp` includes
lwIP UDP types. Its manager shares the existing single stack owner and packet
policy; it has no host UDP or resolver entry. PCB allocation, ephemeral bind,
connect, send, receive callback, pbuf release and teardown all run on owner.
Each message queue owns its complete payload and sender tuple; borrowed caller
buffers never survive a call. Receive entries use a single owner producer and
one admitted reader: an atomic slot state publishes the whole entry, then
claims it for copying or dropping before reuse. Teardown purges only unclaimed
entries; the admitted reader releases its own charge before manager destruction. No receive
mutex can cause a callback to lose a message while the queue has space.
Closing detaches all UDP callbacks and permissions
before removing the netif, with the original snapshot alive through cleanup.

Run `datagrams-flow-ownership` against the [independent peer](peer.md).
Check whole messages, source filtering, cancellation, pressure and delayed
replies while TCP continues to progress. Repeat with UDP as the first flow
and after reopening. See [UDP freshness](api.md#connected-udp) for the limit
when a peer identity and tuple repeat.

## Static inner IPv6

The raw netif now dispatches IPv4 and IPv6 input and uses the same checked
packet-output gate for either family. It installs the explicitly assigned IPv6
address as preferred without a link-local address, autoconfiguration, DAD,
router solicitation, DHCPv6 or MLD. Its output needs no neighbor discovery or
link-layer address. Forwarding and IPv6 fragmentation/reassembly are disabled;
the packet validator rejects all extension/fragment chains before stack input.
TCP and UDP bind the exact configured local address matching their remote
family; address order has no meaning. The common policy still checks local
source, peer source, destination and tuple in both directions. No new backend
operation or public ABI type is introduced.

The optional `dual-stack` suite runs TCP and UDP through the independent
WireGuard Go peer for all four inner/outer combinations and IPv6-only owner
configurations with either outer family. Peer receipt hashes verify exact
4096-byte TCP and 101-byte UDP delivery. Tests also exercise prefix denial,
missing-family denial, wrong UDP sender rejection, authentication and close.
Client linker observations require exactly one pinned outer UDP socket and no
host resolver call. This is local functional coverage; independent leakage,
path MTU qualification and future operating systems keep their separate gates.
The new private address conversion header remains a vendor adapter and is
registered in both top-level and standalone portability inventories, including
production-only builds.

## MTU and constrained-path evidence

`wgc_config.mtu` limits inner IP bytes. The exact locked engine pads transport
plaintext to a 16-byte multiple before adding its 16-byte header and 16-byte
tag; it does not cap padding at the inner MTU. Use the provisioning equation
and minimum-family constraints in `api.md`, including the extra four padding
bytes at inner MTU 1420. The explicit `TCP_CALCULATE_EFF_SEND_MSS=1` port setting
keeps MSS bounded by each netif MTU and IP family below the fixed 1360 ceiling.
UDP already derives its whole-message limit from the same MTU.

The `mtu` CTest label adds 16 local independent-peer cases. Eleven fitting
paths cover both inner/outer families, IPv4 MTU 576, IPv6 minimum 1280,
aligned MTU 1408, maximum 1420 and outer IPv6 budget 1280 with IPv4 inside.
Each verifies 65536 TCP bytes plus orderly EOF, empty and exact-boundary UDP
echoes, boundary-plus-one rejection and exact independent receipt digests.
Owner-side instrumentation records actual submitted IP lengths, TCP segment
data, UDP payload maxima and advertised SYN MSS. A transparent userspace UDP
proxy records actual encrypted transport lengths and enforces a finite outer
IP-size budget in both directions. Its boundary observation verifies the
real engine overhead/padding, rather than assuming that inner MTU equals
outer payload length.

Five intentionally undersized paths pass the real handshake but drop oversized
encrypted data without delivering ICMP. They exercise finite UDP receive,
TCP read and backpressured write deadlines. The tests observe an actual pending
UDP wait, close the tunnel and require that call to settle before accepting the
bounded-close result. All proxy threads and peers settle on failure too.
One case isolates the padding edge: inner IPv6 MTU 1420 produces 1504 outer
IPv6 bytes and is dropped by a 1500-byte path, while inner MTU 1408 fits it.
Only lengths, counts, deadlines and payload hashes are retained. The model
filters ICMP by delivering only UDP; it is not a kernel MTU/firewall change or
a claim about a deployment's ICMP behavior. Host route and resolver file hashes
must remain unchanged, and the client still opens exactly one pinned UDP
socket with no host DNS. Native deployment PMTU and independent leakage
qualification retain their separate gates; dependency release blocks remain.

## Bounded resolver transport

`dns.hpp` is a portable private interface, independently compiled by the
platform suite including `BUILD_TESTING=OFF`. `resolver_api.cpp` uses the common
C exception/output guard and pins tunnel call admission through result copying.
`resolver.cpp` is a registered vendor adapter solely for the locked sodium
transaction randomness. It includes no native networking headers and creates
only existing inner `Datagram` flows. The normal owner alone touches UDP PCBs,
pbufs, packet permissions and teardown; parsing occurs on the calling thread
over its owned bounded response. The admitted call keeps the immutable
configuration alive through close. There is no global resolver state or cache.
Resolver allocation uses nonwaiting slot attempts, distinguishing internal
mutex contention from context exhaustion. Only contention retries, with private
one-millisecond waits capped by the original lookup deadline. Per-generation
admission limits resolver calls to 32, including at most 64 temporary Linux wake
descriptors. UDP initialization uses that same deadline. Cleanup publishes sticky
cancellation and uses an immutable owner-wake copy while parent admission is
still pinned. It never waits behind the owner's queue mutex after expiry.
The ordinary retained UDP cancellation path still uses its detachable wake pair.
An owner held during actual PCB allocation verifies bounded initialization and
cleanup; further lookups under that held slot lock respect finite/zero deadlines.
Actual UDP context exhaustion still returns resource immediately. Consecutive
normal calls use no consumer retry, and exact query receipts reject duplicates.

The upstream lwIP DNS app remains excluded and `LWIP_DNS=0` is unchanged because
its advisory gate has not been resolved. This private parser does not imply
that the upstream resolver is fixed. Keep all engine/TCP/DNS release gates in
`dependencies.md`. The `resolver` tests exercise bounded wire parsing and an
independent local peer's controlled inner resolver, including wrong-source
injection and zero host lookup attempts. These local checks do not replace
independent egress qualification or establish support for another platform.

Hostname dialing stays in `resolver_api.cpp`: one counted tunnel call pins the
immutable configuration across lookup, numeric candidate admission and result
publication. Each failed stream is canceled/released before a definitive-reset
retry, and each attempt receives the same original absolute deadline. There is
no alternate-family fallback. The per-stream C handle owns a fixed 255-byte
original-name buffer for caller TLS verification/SNI; no vendor type, allocator
or borrowed input survives in it. The readonly metadata remains tied to that
handle through close and cannot reference a later tunnel generation.
