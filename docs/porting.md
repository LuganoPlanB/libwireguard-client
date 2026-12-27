# Private module and port boundaries

Linux x86_64 is the only client target. Implemented pieces include the C error
and configuration utilities, owned configuration snapshot, exception guards and
runtime primitives. Transport facades remain private design contracts. The
standalone `tests/platform` project compiles all sixteen portable private headers
in `src/internal`, `src/config.hpp`, `src/packet_validation.hpp`, `src/bind.hpp`
and `src/packets.hpp` independently as the first and only project include under
strict C++20. The private `bind_bridge.h` and `packets_bridge.h` each have separate
C17 and C++20 isolation consumers. `internal/config.hpp` and `config.hpp` have distinct
consumers for their borrowed-view and owned-snapshot interfaces. `runtime.hpp`
declares the portable runtime, exercised by the isolated in-memory backend and
real Linux implementation. CMake boundary rules and deliberate-violation tests
enforce the separation. `src/platform/linux` implements clock, thread, mutex,
event, cancellation and connected UDP primitives. No additional
operating system is implemented here.

## Source dependencies

An arrow means “depends on the private interface”, not an execution thread.
All first-party implementations will be C++20 except narrow C vendor bridges.

```mermaid
flowchart TD
  api[C ABI utilities and future transport entries] --> tunnel[tunnel: orchestration]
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

The header include graph is acyclic: `types` is the private C++ value leaf;
`internal/config`, `packet` and `runtime` depend on it; `policy` includes
`internal/config` for the borrowed snapshot view. `packet_validation.hpp` also
includes only `internal/config` and standard value headers. `src/config.hpp`
adds the owned snapshot over `internal/config.hpp` and the public C value types.
The portable API guards, operation seam and config-backend interface also use
the public C value types without exposing vendor storage. `engine` and `owner`
include `internal/config` and `packet`; `tunnel` includes `internal/config` and
`owner`. The tunnel implementation may include
`engine`, `policy` and portable `wgc::platform` runtime declarations. These
portable runtime headers expose no OS or vendor types; orchestration may use
them without selecting a backend. Config and policy remain value-only and do
not include even the portable runtime. Config, policy and orchestration never
include native OS/backend or vendor headers. Callbacks allow owner and engine
to exchange packets without including one another. The runtime cannot call
upward into orchestration. Composition owns all callback contexts and the
owner-to-engine transmit admission gate.

`src/config.cpp` validates caller input and owns its snapshot through the narrow
`src/internal/config_backend.hpp` interface. Only the implementation in
`src/internal/config_backend.cpp` includes upstream sodium headers and types.
That isolated adapter uses the exact locked implementation table and upstream
failure/zero-result checks for pure validation, and sodium's secure wipe for
owned key storage and temporaries. It does not initialize sodium or access its
mutable dispatch; the future engine still uses ordinary initialization and
dispatch. A dependency upgrade must recheck the private interface, table
immutability, primitive purity, wipes and parity with the initialized public
backend. See `api.md` for the tested ownership/error contract. Config and policy
implementations keep OS and vendor headers outside their common layer.

Noisetun API calls belong only in the engine implementation and its C bridge.
The pinned `wireguard.h` is incompatible with strict C++20; use the independently
compiled C bridge pattern demonstrated by `cmake/probes/probe_bridge.{c,h}`.
A production bridge must expose only opaque C handles, counted integer/byte
arguments and C-compatible callbacks, with no vendor structs in its header.
Bind glue validates the engine destination against the one configured numeric
peer, translates it privately, and calls only the connected UDP backend.
Send has no caller-selectable destination at that backend boundary. Standard
bind, OS TUN, UAPI and fd cancellation adapters stay out of the source list.

lwIP types belong only in owner, packet, stream, datagram and resolver
implementations, including private implementation headers. `pbuf`, `tcp_pcb`,
`udp_pcb`, `ip_addr_t` and `netif` never appear in these common interfaces.
No vendor allocator crosses into a caller; copy or release on its owning side.

## Data, threads and lifetime

| Interface | Owner and permissible calls | Buffer and callback lifetime |
| --- | --- | --- |
| Types, config, policy | Value checks may run on caller threads, without I/O | Network-order address octets, host-order port and monotonic nanosecond deadline. Public caller buffers are borrowed only during validation/open. Validate bounded arrays into an owned `ConfigSnapshot`; its noncopyable secret storage wipes transferred and released buffers. Internal `ConfigView` copies only metadata and spans into that snapshot, including keys; those spans remain valid while the snapshot lives. Reject scoped addresses until a scope contract exists. |
| Tunnel | Open/close serialized on a control thread; flow operations may come from caller threads while open | Owns the immutable validated snapshot, owner, engine and transmit gate. Keeps snapshot-backed views alive through owner/engine shutdown and joins; it never duplicates secret arrays in another config value. Contains all exceptions at future C entry points; status errors never cause host fallback. Closing rejects new commands, then closes and drains transmit admission before engine stop. |
| Packet | Exactly one owner; move into each bounded queue | `Packet::copy` checks caller limit before allocation; span from `bytes` is borrowed until move/destruction. Every submit/receive consumes even when rejected. Queue admission enforces both packet and byte budgets. No retained app span. |
| Owner | One stack worker owns every lwIP object and timer; caller threads use only the command facade | Copies write/name inputs before return. Outputs are copied within read; count is zero on failure. Generation-checked flow IDs prevent stale reuse. Every transmit, including timers and queued work, passes through the tunnel-owned gate. Receive queues owned authenticated packets; never calls lwIP on engine workers. Resolve completion and flow data remain owner-owned until consumed/cancelled. |
| Engine | Control thread starts/stops; stack owner submits only through the tunnel gate; vendor workers invoke receive | Start owns transport preopen. Copies of `ConfigView` borrow the tunnel-owned snapshot; any required vendor-owned key state must have explicit teardown/wiping at its adapter. Submit never overlaps start/stop. Receive callback consumes an authenticated packet and queues it without app/lwIP calls; owner ingress and snapshot remain alive until engine join. Catch allocation/other exceptions before returning through C. Workers never invoke lifecycle operations. |
| Platform runtime | Native owners remain opaque; only internal adapters use them | No descriptors, pthread objects, native address structs or system error numbers cross common headers. No generic host connect, resolver, caller transport hook or bypass. |

Facade move operations require stopped objects with no concurrent operations;
active callback contexts have stable addresses. The control thread owns the
facades through shutdown. Destructors and stop/close are nonthrowing. No thread
may close or destroy an object concurrently with another facade operation;
the tunnel's close gate first prevents admission and settles callers. A failed
start unwinds acquired resources in reverse order and leaves the object stopped.
Read, dial, DNS and cancellation completion semantics will be specified by
their behavior milestones; these declarations do not claim those behaviors run.

## Operation traces and deny points

1. **Open:** C entry validates input shape → portable config validation copies
   bounded immutable values → owner initializes raw stack and bounded queues
   with tunnel transmit gate closed → `Engine::start` preopens/checks one
   pinned-peer UDP transport through the platform runtime, installs C bridge
   callbacks and starts workers → tunnel opens transmit gate and publishes
   readiness. Early owner output is rejected with closed status. Any failure
   closes only acquired resources and publishes no usable tunnel. The pin's
   `wg_device_up` alone is not proof of bind startup.
2. **Dial/write:** C facade → tunnel admission → destination policy (empty
   routes, excluded destination or omitted family means denied) → owned bounded
   command → single owner → raw TCP/UDP → owned IP packet → tunnel transmit
   gate → engine queue →
   noisetun → checked bind glue → connected UDP to the pinned peer. The lwIP
   worker never calls a host TCP or resolver API.
3. **DNS:** copied bounded name → owner resolver state → configured numeric
   DNS endpoint checked by the same policy → inner UDP/TCP path above. A/AAAA
   replies stay in owner state and become typed addresses; failure is an error,
   never a host resolver request. lwIP DNS is disabled until its release gate
   and designated DNS milestone are resolved.
4. **Receive:** pinned source → engine authentication and AllowedIPs → receive
   callback transfers owned IP bytes to bounded owner ingress → checked inner
   packet/source → owner worker → existing matching flow/resolver → copied
   caller output. Drop unsolicited, malformed, excluded and overflow traffic.
5. **Cancel:** caller ID → tunnel admission → owned cancellation command →
   owner generation check → close that flow/resolver state and settle pending
   work. It does not close unrelated app sockets or the process transport.
6. **Shutdown:** control thread closes caller admission and settles active facade
   calls → tunnel atomically closes transmit admission and waits for all admitted
   `Engine::submit` calls to return → late owner callbacks (including timers,
   queued work and cleanup output) consume/drop their packet with closed status,
   without entering engine → `Engine::stop` cancels TUN/bind waits, joins engine
   workers and stops receive callbacks → close device and invalidate its pointer
   → owner drains/releases stack objects on its own thread, wakes and joins →
   destroy gate, queue and callback contexts → release remaining runtime resources.
   Owner ingress stays alive and bounded/rejecting through engine join. The gate
   and callback contexts stay alive through owner join; the gate wait must not
   hold any lock needed by submit completion or receive. No callback blocks on
   another queue; failed admission drops/returns status. Never call device close
   from a worker, callback or while holding a queue lock. Partial-start cleanup
   uses the same order for whichever components were acquired.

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

This child changes no vendor sources. Rechecked noisetun
`ce8beedaca9533f500501e3037c7e74c171f74bb` against the accepted inventory in
`docs/dependencies.md`. `src/device/wg_device.c:368-382` ignores negative bind
open returns; production must preopen/check transport or carry a reviewed
isolated lifecycle patch. At `:550-594` bind cancellation precedes worker
joins, and `:1011-1045` TUN cancellation precedes joins and close. Supply both
cancel callbacks; they wake without freeing. `wg_device_close` frees its
handle; clearing the adapter's pointer is required.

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
| Windows | Winsock and native synchronization backend; separately adapt vendor workers and endpoint representation. Native cancellation, leak and independent-peer tests before support. |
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
reverse acquisition order. It retains the L3.1 transmit-gate and ingress lifetime
rules. Partial startup follows that order for acquired objects only.

## In-memory runtime evidence and reuse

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

`shared_contract.cpp` contains six cases using only runtime functions: clocks,
thread join/exception containment, scoped locking, wake-before-wait,
cancel-before-wait and invalid UDP arguments. Rebuild those cases against each
native implementation as it lands; UDP validation then belongs to its authorized
native socket lane. `fake_contract.cpp` adds twelve deterministic fake-specific
cases for virtual clocks, wake/cancel during event/UDP waits, exact expiry,
shared cancellation across waits, lock contention, scripted peer filtering,
truncation, invalid datagrams, same-peer socket/lifetime isolation and all
seven resource acquisition failure positions. Its controls are test-private;
native lanes need their own injection/peer fixture for equivalent scenarios.

The fake archive passes an `nm` check for zero named network or direct syscall
imports. The executable additionally links fail-closed wrappers for socket,
send/receive, resolver and direct syscall APIs and reports zero attempted calls
in every runtime case. A separate positive guard test calls socket and verifies
interception with one attempt, without forwarding to libc. The wrappers use the
Linux x86_64 ABI and are test-only. This is source/link/runtime API evidence for
the in-memory suite, not a kernel syscall trace or the later production egress
guarantee; strace is unavailable here. No host socket is opened by this suite.

## Build boundary rules

`cmake/Portability.cmake` is shared build policy. The standalone platform project
and top-level static-core projects use it, register their complete explicit
source/header lists, and call the checks after composing
targets. Never obtain a build source list with a directory glob. The checker's
directory walk detects additions missing from those explicit lists, including
private headers; it does not select objects to compile.

| Rule | Current enforcement |
| --- | --- |
| Target selection | `wgc_select_backend` uses `CMAKE_SYSTEM_NAME`, `CMAKE_SYSTEM_PROCESSOR` and target pointer size, never `CMAKE_HOST_*`. Only Linux x86_64 LP64 is supported. A compiler try-compile verifies Linux/x86_64 macros, pointer/long widths, little-endian values and native aggregate size/alignment. Packing changes fail even if metadata still says x86_64. Cache identity includes module bytes, compiler, target, sysroot and per-configuration flags. |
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

When a production static target exists, call
`wgc_add_production_archive_check` for it. It requires the selected production
backend and checks archive members/demangled symbols for known fake runtime,
test controls and network wrappers. This hook is already exercised on an
isolated composition fixture archive, including Release and deliberately
contaminated inputs. Static-core attaches this same hook to the actual
`wireguard-client` STATIC target, including builds with testing disabled. The
hook's CTest inspection runs when testing is enabled; source/backend composition
checks remain active in production builds. Shipping readiness remains subject
to the release gates in `docs/dependencies.md` and the later integration gates.

Twenty-seven fixture cases exercise clean composition, poisoned build-host fields,
unsupported target OS/architecture/pointer size, an actual packing ABI mismatch,
POSIX/Windows includes, native conditional/type leakage, adapter include and
resolver leakage, common resolver/POSIX/Windows imports, unregistered source,
backend combinations and omission, fake production selection, private-setting
leakage, C/C++ language overrides, GNU extensions and test-object archive
contamination. Clean fixtures compile separate C17 vendor/bridge units and
C++20 common/adapter/backend/consumer units; their seven checks verify both
linking and archive inspection. Fixture functions are test composition tags,
not runtime implementations or platform stubs. Negative cases must fail at the
intended phase with their named diagnostic. Their configure/build/check logs and
exact command arguments remain in each build's `boundary-*` directory.

## Local interface, runtime and boundary checks

```sh
cmake -S tests/platform -B /absolute/scratch/platform-debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DBUILD_TESTING=ON
cmake --build /absolute/scratch/platform-debug --verbose
ctest --test-dir /absolute/scratch/platform-debug --output-on-failure \
  --no-tests=error -L portability
```

Repeat with Release and a separate build directory, and with Clang where
available. Sixteen independent C++ header consumers, four C/C++ bridge-header
consumers, one value/ownership test,
six shared and twelve fake runtime cases, a positive network guard check and a fake
archive import check remain registered. Three actual source/command/object
boundary checks plus five API/config/policy/packet-validation common-object import checks and 27 fixture
cases bring the portability suite to 76 tests. They establish
interface isolation, in-memory runtime behavior and build boundary enforcement;
they do not execute the declared tunnel, stack, packet, engine or a native UDP
implementation. Run this accumulated portability suite after each later change.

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
No engine portability patch is necessary for these primitives; vendor pthread,
futex, timer and eventfd assumptions remain isolated and retain the accepted
device-probe and future lifecycle gates.

Run the native primitive lane with the platform configure/build above, then
`ctest --test-dir /absolute/scratch/platform-debug --output-on-failure
--no-tests=error -L linux-port`. Five shared cases cover clock ownership, thread
join/exception containment, scoped nonrecursive locking, wake-before-wait and
cancel-before-wait. Seven native cases cover signal/cancel during poll, one
cancellation waking multiple events, injected EINTR with original-deadline
expiry, descriptor zero/reuse, failed startup/retry, and move/repeated wake
cleanup. The interruption is deterministic linker-level fault injection, not
an installed signal handler. A thirteenth check inspects actual `nm`/`readelf`
imports: only libc, libstdc++, libgcc_s, optional libm and legacy pthread/rt
system libraries are permitted for an ordinary probe. Required primitive
imports are checked on the actual backend object before executable sanitizer
interposition. The Clang ASan/UBSan test lane additionally permits glibc's
libresolv only when that backend object imports `__asan_init`; this dependency
belongs to the test instrumentation, not the ordinary backend. Current glibc resolves pthread/clock services
in libc. There is no third-party runtime, driver, privileged capability or
daemon requirement. These checks do not claim UDP or tunnel behavior or syscall
confinement.

## Native Linux shutdown qualification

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

All 16 native checks run alongside the 76 accumulated portability checks,
including both pure policy objects' import checks, for 92 standalone tests in total.
The standalone project also configures/builds with `BUILD_TESTING=OFF`:
source registration remains complete while fake backends, native runtime test
harnesses and their wrappers are absent from its compile graph and output
artifacts. The sixteen C++ header consumers, four bridge-header consumers, value
consumer, common probe and five common API/config/policy/packet-validation
objects remain compiled: 27 units in this OFF lane.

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

`src/policy.cpp` consumes only the portable snapshot view and value headers.
Its network-order CIDR checks, local-source admission and bounded engine
AllowedIPs output use no runtime or vendor service. `internal/policy.hpp` remains
one of the independently compiled private interfaces. The top-level `policy`
CTest label exercises the address decision table, owned normalized snapshots,
resolver denial and parity with the locked engine's actual IPv4/IPv6 trie through
a test-only C bridge. It opens no sockets. Common-object import checks apply in
both the standalone and top-level builds; production OFF still compiles and
archives policy while excluding the tests and bridge. Native packet, flow,
engine lifecycle and future-platform qualification gates remain required.

Route admission is invariant under host-bit normalization. IPv6 prefixes wholly
inside mapped `::ffff:0:0/96` or scope-dependent `fe80::/10` are rejected;
broader prefixes such as `fe80::/9` and `::/0` are admitted even if their supplied
representative has mapped/link-local bits. Concrete addresses remain subject
to the full unicast checks, so those broader routes never admit mapped or
link-local destinations or local sources.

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

Only saturating counters for admitted packets and sanitized drop reasons are
retained; no address, payload or key enters a diagnostic. Tests exercise both
families/directions, valid and malformed headers, MTU edges, flow registration,
unsolicited opens, related errors and 32,000 deterministic mutated-length checks
against exact-sized buffers, including the Clang ASan/UBSan lane. These are local
synthetic checks, not a tunnel, peer, flow-delivery or leak guarantee. Actual
owner/engine wiring, protocol enablement and all dependency release gates remain
required by later milestones.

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

The `outer-udp` CTest label runs each loopback family independently, shared UDP
arguments, partial socket startup/retry, nonblocking pressure, short sends,
lost descriptors, interrupted deadlines, cancellation and 100 close cycles.
The native vendor-table driver exercises open/send/receive/cancel/close for both
families, including cancellation of an observed blocked recv. Tests also
verify ordered distinct TX datagrams through the real C table, counts
1/3/128, invalid counts and later elements with zero OS attempts, and partial
batch pressure, permanent failure and cancellation with no suffix or retry.
Linker wrappers inject faults and observe entry to poll only in test executables. These are
local synthetic transport/callback checks; no WireGuard handshake, remote peer,
inner traffic or independent egress observation is claimed. All dependency
release blocks and later engine/integration gates remain required.

Endpoint enforcement has a separate `outer-udp` lane for each family. Two actual
loopback endpoints observe arrivals while the real vendor table receives changed
address, port, family, zero-port and unknown-family destinations. Each case
records seven callback requests, five rejections, two socket sends and two
arrivals at the pinned endpoint, with zero arrivals at the other endpoint.
Ten off-peer replies to the client's actual ephemeral tuple leave an observed
receiver blocked; the pinned reply then completes it with the original tuple.
These checks use synthetic bytes and retain counters only.

Because a connected Linux socket already filters other peers, separate test-only
recvmsg wrappers mutate source metadata after an actual valid receipt. Address
(with the correct port), port, family and a short returned address length each
have independent cases for both families; IPv6 also tests a nonzero scope.
Each corrupted receipt must be discarded without changing caller bytes or count,
then the original valid source must still succeed. Four IPv4 and five IPv6
mutations therefore exercise the backend's own comparisons independently of
kernel filtering. No source mutation hook is compiled into production objects.

Test-only linker instrumentation counts attempts before libc and verifies one
family-specific UDP socket and one connect to the immutable tuple. Separate
positive controls prove that forbidden TCP and resolver operations are caught
without forwarding them. The real production callback paths then require zero
alternate-transport or resolver attempts. An import audit checks the backend's
actual connected-UDP services, rejects alternate socket/resolver/direct-syscall
imports, and applies the portable import check to both C++ and C bind glue.
These are API/link controls, not arbitrary-code confinement or a syscall trace.

Actual socket shutdown separately tests failure from send and receive. The
descriptor remains owned until normal close, so the test cannot reuse its number
under a live receiver. The callback reports an error, latches failure and cancels;
later open/send requests make no new socket, connect, send or resolver attempt.
No post-failure payload reaches the peer. Shutdown completes within one
second and descriptor counts return to baseline. The owner still must cancel
and join users before releasing resources; no transport recovery or host fallback
is introduced.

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

The `packet-loop` label currently covers chained pbuf copying and release,
MTU/MTU+1, policy denial, independent packet/byte pressure, byte-ring wrap,
engine offset/batch conventions, empty ingress, allocation-failure cleanup and
observed close races. A contention test pauses a worker after actual queue-lock
acquisition and requires valid/invalid output, dequeue and a faulted owner
try-lock to complete before release. Refused output changes neither permission
metadata nor queue contents. A valid differentiated multi-entry vendor write
checks complete and partial admission, FIFO prefixes, exact dropped suffixes
and buffer reuse immediately after callback return. The close tests pause
callback admission before its queue lock and observe the actual native wait for
an empty read. Every hold is released and every user joined, including failure.
Tests use synthetic bytes and intercept host networking.
Real engine orchestration and all dependency/network qualification release gates
remain required.

## Single raw-IP stack owner

`src/owner.cpp` implements the private owner worker, not a public transport API.
One process slot serializes the private NO_SYS stack across owner lifetimes.
The worker initializes its monotonic clock and the normal locked sodium runtime,
then initializes lwIP once. Later lifetimes reuse private stack globals and call
`sys_restart_timeouts` on the new owner before processing work. All owner-scoped
timers are removed with their exact callback/context pair before that context is
destroyed. No owner context survives in the global timeout list. Stack-internal
cyclic timers have static contexts; later flow modules must close all their PCBs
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
owner-to-engine bypass is installed. Actual TCP/UDP/DNS facade definitions remain
in their later milestones; the private actor-only permission/IP/timer primitives
are neither raw sockets nor exported C operations.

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

The owner tests intercept every first-party stack entry, route/output callback
and timer callback and require owner thread identity. Custom-pbuf test allocation
has an exact release callback, exercising real successful stack consumption,
input errors and allocation failure without cross-thread frees. Tests also cover
32-bit millisecond wrap with virtual monotonic time, sustained command/input
producers while a timer expires, both command caps, idle waits, wake-before-wait,
TX-read/stats contention with pending and empty RX, clock/handler failures,
single-owner admission and twenty stop/start cycles with timer cancellation.
Fault cases cover both output-copy allocations, gate refusal and real TUN queue
pressure before first and subsequent sends, related-ICMP signature preservation,
valid recovery, ordered ready/cancelled commands, exact timer boundaries and
preemption after the sleep query. Test observer notifications synchronize with
their predicate-wait mutex; repeated focused runs retain every execution result.
All holds have bounded cleanup and joined users. These are native local stack
checks, not a live tunnel, TCP/UDP flow or independent-peer qualification.

## Real device lifecycle wiring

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

The `lifecycle` CTest lane provisions a separate loopback peer process with
disposable identities in `tests/integration`, using only keepalives for traffic.
It covers a real handshake in inline and worker modes, optional PSK, wrong key,
silent peer, concurrent opens, strict status layout and startup resource faults.
The peer's pipe coordination belongs only to the harness. These are local same-
engine feasibility checks; standalone cross-implementation interoperability,
application flow delivery and independent egress observation remain later gates.
All security/release blocks in `dependencies.md` remain in force.

## Teardown and generation qualification

The numeric TCP adapter `src/stream.cpp` owns every PCB operation and callback
on the stack owner. Its portable `stream.hpp` exposes only counted borrowed
buffers, absolute deadlines and retained private storage. The C entries in
`stream_api.cpp` retain the tunnel reference through flow release; close detaches
callbacks, aborts PCBs and retires packet permissions before destroying owner
state. Error callbacks clear the already freed PCB. Read/write/dial waiters use
separate portable events and sticky terminal state. At most 32 contexts each
hold a 16KiB receive ring and a 4096-byte owned write ring. Only consumed receive
bytes are credited. Owner contention schedules a one-millisecond retry only
while a caller holds stream/admission state; idle streams add no polling tick.
Dial uses atomic counted admission to pin its owner generation without holding
control. Stream-slot admission retries a nonwaiting mutex attempt on private
one-millisecond waits capped by the original deadline. At most 32 factories
may own these temporary waits (64 additional Linux wake descriptors); a further
contender reports resource exhaustion. Wake owners close before their admission
permit is reused. A 33-caller held-owner test checks exact resource/cancel/NULL
outcomes and descriptor return before releasing the owner. Parent interruption is
checked on each retry and through dial completion; expiry never reacquires the
stream mutex held by owner callbacks. Zero/50ms regressions hold status control,
owner slots and tcp_connect stream locks, release an already-expired native
wait while the owner remains held, interrupt retries with close/cancel and
verify NULL failure outputs plus clean retry/new-generation admission.
Tunnel admission counts each dial/read/write through result publication. Close
rejects new calls, cancels streams and waits for admitted calls before teardown;
an observed held result verifies that close cannot return ahead of settlement.
The final call notification precedes the final active-count decrement, so close
cannot reset its event while a completing call still uses it. A held notification
regression exercises that exact order. Connected callbacks check their original
deadline before publishing readiness; one atomic dial outcome serializes expiry,
cancel/error and success publication. Tests hold the callback across expiry or
cancellation and hold on-time readiness before cancellation, then release and
settle every actor, require NULL failure outputs and recover more than 32 slots.
Tunnel release closes runtime resources immediately; retained stream references
preserve their bounded closed contexts and parent storage and cannot prevent a
new generation opening. Each generation keeps at most 32 contexts charged,
including retained canceled/reset handles: 640KiB of payload rings, fixed
metadata/mutex/clock owners and 128 Linux wake descriptors. Owner detaches PCBs
on retirement; it does not recycle a retained context's slot. Final reference
release makes a retired slot reclaimable at the next dial without timer work.
Unpublished failures with no started PCB can also be reclaimed directly; any
started PCB/callback/permission cleanup remains owner-only and is explicitly
woken. Tests freeze owner outside stack/timer work, release a charged terminal
handle and exercise 64 unpublished failures in that same slot before resuming
owner. Canceled and reset variants both exceed 32 lifetime successes with a
fixed descriptor/resource count and reject further retained allocation.
Successful writes copy an exact positive prefix at caller admission; failed
writes leave no pending owner acceptance. Queue/control admission does not wait
behind a held internal control mutex. Queue-lock contention uses nonwaiting
attempts and finite one-millisecond event waits capped by the original deadline.
Read and write use the same acquisition path before inspection and after an
expired wait; neither can block behind a held caller/owner queue mutex. Held
writer, owner and post-timeout read cases verify zero/50ms/cancel outcomes with
untouched output buffers; the actual retained-pbuf refusal proof remains separate.
Cancellation publishes its sticky state and wakes callers without waiting for
the queue lock; a successful atomic ready observation commits the prefix before
any later cancellation. Incoming IP pbufs use the fixed RX pool independently
of the 64KiB TX heap.
Heap-backed RX can drop ACKs/data when 32 queued TCP writers fill that heap,
so outgoing packets alone use PBUF_RAM. A controlled test fills the actual
heap, proves an ACK-sized RAM allocation fails, and processes a payload through
PBUF_POOL before freeing the pressure. The aggregate lane stages 4096 bytes
with a distinct pattern on each of 32 streams, observes ERR_MEM on every flow,
and releases all writes
together, verifies exact per-stream data/credit and rejects duplicate trailing
bytes. Both sequential and 32-concurrent-reader variants retain their 12s call
budgets and 180s watchdog; test-only counters expose RX allocation drops and
peer queue/refusal/backoff state.
Owner splits queued bytes by actual send space, copies
into lwIP, and rearms a refused write through sent/poll callbacks. Ordinary data
progress signals only the affected read/write event; terminal failure wakes all.
Private payload-free snapshots count accepted/submitted/received/consumed/credited
bytes, peaks, refusals and memory pressure. At most 32 streams own 640KiB of
payload rings in total; fixed vendor pools remain an additional shared bound.
The focused flow lane starts two numeric dials together; the peer holds its first
SYN-ACK until a distinct second client tuple arrives, then releases both before
two simultaneous 2MiB patterned echoes or the small-window case. Other cases exercise a slow
1MiB reader plus an independent 64KiB probe, real 4096-byte Linux UDP buffers
with a test peer advertising 512-byte windows, forced tcp_write ERR_MEM,
short/zero/timed writes, same-direction busy, held queue/control mutexes,
and all 32 occupied stream slots. Fairness requires the effective TCP receive
window (10880 bytes, smaller than the physical 16KiB ring) to be full, with zero
application consumption/credit, full queued writes and an observed zero TCP
window before the independent probe. During-probe samples verify that receive
window and credit remain stalled while the other flow completes within 8s.
Receive contention retains the exact pbuf,
retries it through lwIP and credits only consumed bytes; the regression checks
that retained buffer is freed once. Test-only holds always release before joins.
The standalone portability project isolates the new stream and handle headers,
including its testing-OFF compilation lane. The `streams` lane uses a separate
unprivileged loopback peer process with ephemeral keys and the public C echo
example, without the Unix fixture runner. It checks connect failures, in-flight
cancel/close, parent retention, exact 4096-byte comparisons and engine counters.
Reordered traffic uses an observed peer-side packet hold/release and actual TCP
retransmission. The explicit `TCP_QUEUE_OOSEQ=0` functional profile drops out-of-
order segments; it is not security qualification or resolution of any release
block. The close-direction lane exercises separate null-pbuf FIN under a held
reader mutex, FIN with retained trailing payload, buffered reads before EOF,
queued write-before-FIN ordering, explicit ERR_MEM and native TF_CLOSEPEND
retries, crossing FINs, reset, interrupted reads/half-close and parent close.
Null-pbuf EOF publishes atomically without acquiring the receive queue lock.
After TX half-close, an occupied queue lock transfers closing payload pbufs
to a bounded owner-held chain instead of leaving them in lwIP refused_data:
a FIN ACK can retire that PCB before lwIP retries refused data. EOF is hidden
until the chain is copied into the receive ring, and pbufs are freed exactly
once without premature credit. Uncredited payload is bounded by the effective
receive window and fixed vendor pools, in addition to the stated ring storage.
Existing pre-shutdown refused_data must drain before local FIN is enqueued.
A half-close shares writer admission; its admitted request remains irreversible
after a timeout, while success means FIN was queued, without waiting for ACK.
LAST_ACK retirement reports ERR_CLSD, clears the already-freed PCB token and
preserves orderly EOF/buffered payload. Before any later PCB access, the owner
validates its address and callback argument against live active/TIME_WAIT lists.
New/bound CLOSED PCBs have no timer and remain directly owned until connect.
TIME_WAIT callbacks are detached; its argument remains only an identity marker
while the manager retains charged stream state. Cancel/stop removes that PCB
before state release. Silent timer/allocator retirement is detected without
dereferencing a stale token. A controlled owner-thread test runs actual slow
timers through TIME_WAIT expiry before the next drive and then dials again;
retained handles continue to report EOF and cannot reach a new connection.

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
netif removal. DNS remains disabled and requires its designated later tests.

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

The native lifecycle teardown lane checks 1000 open/double-close cycles with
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

The `datagrams-flow-ownership` lane uses the independently implemented local
WireGuard Go peer from `tests/interop`. It tests zero-length, binary and exact
MTU payloads, oversize rejection, FIFO boundaries, same-remote and routed-remote
isolation, short and zero-capacity receive buffers and wrong sender ports at
MTU 576/1280/1420. The independent peer logs only payload digests/counts and
successful wrong-port injection counts. DNS in the library stays disabled.
The pressure lanes reserve message/byte quotas together in one atomic word
per direction, independently from packet/TCP storage. Logical UDP occupancy is
at most 128 messages and 32KiB each way, with eight entries per flow. Only a
queued message owns a reservation, released exactly once on submission,
consumption, short-buffer drop or teardown. Counters and peaks contain no data.
Per-flow input overflow drops immediately. Shared quota waits retry on bounded
one-millisecond intervals capped by the original deadline, without cross-flow
event ownership; idle flows add no tick. Owner sends at most one message per
flow per turn, so UDP flood/pressure cannot monopolize stack processing.

Controlled independent-peer cases inject a gap, duplicates, reordering,
64-message floods, global message/byte pressure and delayed old replies while
a concurrent TCP echo must keep progressing with exact bytes. Linker-only
test instrumentation holds stack send pressure and observes actual native
wait entry before flow cancellation or parent close. Cleanup releases every
hold, joins users and requires fd/thread baselines. Additional cases exercise
32 charged/retained contexts, actual recycled PCB addresses, stale callback
injection and actual inner source-port reuse across fresh peer configurations.
Within a generation the allocator never reuses ports 49152–65535 and fails at
exhaustion. The exact-tuple/application freshness limit across same-identity
reopens is explicit in `api.md`; UDP is not made reliable or replay-aware here.
Cold-start lanes begin with UDP, without a TCP warmup. Harness readiness accepts
partial JSON publication only within its bounded deadline, records actual
working directories, and reaps both peer generations on all exits.

These UDP ownership tests do not qualify independent egress or future OS targets.
Dependency security release blocks remain in force.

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

The opt-in `dual-stack` CTest lane runs TCP and UDP through the independent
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
