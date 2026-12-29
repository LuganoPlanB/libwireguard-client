# Native Windows development environment probe

## CI entry point

The `Windows x64` job in `.github/workflows/linux.yml` runs for pull requests,
merge groups and main alongside the four Linux targets. The existing required
`Linux gate` check now requires every Linux and Windows job to succeed. Failed,
skipped and cancelled dependencies fail that gate. Builds inherit read-only
repository permissions and use the explicit `windows-2025-vs2026` image: the
locked sodium static project needs the installed VS 2026 v145 tools.

`prepare` makes one version decision, verifies the locked dependency archives,
and captures exact Git source plus `go.mod`/`go.sum`-verified peer modules.
Windows extracts that source without `.git`, verifies the candidate identity,
sets up the native developer environment, and uses fresh isolated scratch.
Run the same entry point on an owned transferred tree with spaces in its path:

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\ci\windows-checks.ps1 `
  -WorkDirectory 'C:\owned scratch\checks' -InputDirectory 'C:\verified inputs' `
  -GoProxyDirectory 'C:\verified Go proxy' -SourceManifest 'C:\owned scratch\source-files.txt' `
  -Candidate '<full candidate Git SHA>' -Version '0.1.0'
```

The work directory must be beside the source tree. The manifest lists its
tracked files plus explicitly reviewed pending deliverables, one relative path
per line; inputs and Go modules are separate. The runner records source hashes,
candidate and tool identity; runs native environment controls, 182 Debug/Release
contract cases, 23 peer identities, 114 traffic identities, and the 86-case SDK
packaging gate plus four relocated consumers/eight peer cases. Child failures
and missing expected results stop before exposing a zip. The `windows` artifact
contains the qualified Release zip and `windows.json` with candidate, version,
length and hash. `windows-evidence` retains bounded command and result evidence.

Hosted functional checks do not replace Yoga resource/stress measurements,
application egress observations, or the separately reported ETW observer gate.
Optional application TLS remains outside this Windows entry point. No Yoga
login, provisioning profile or personal VPN data is used by the hosted job.
Hosted run/artifact qualification remains pending until observed for a candidate.

Local orchestration controls run without a Windows SDK:

```sh
pwsh -NoLogo -NoProfile -NonInteractive -File tests/windows/ci-checks.Tests.ps1
python3 tests/windows/ci-workflow.Tests.py  # Python 3 + PyYAML
actionlint .github/workflows/linux.yml
```

These fixtures check success and refusal paths plus all 256 aggregate job-result
combinations. They establish orchestration behavior; native results require the
Windows entry point above.

## Complete SDK traffic against the independent peer

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\interop-data.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\data candidate' -InputDirectory 'C:\verified inputs' `
  -GoProxyDirectory 'C:\verified Go proxy'
```

This builds the complete production archive and standalone public-header clients
with MSVC in Debug (`/MTd`) and Release (`/MT`). The C17 and C++20 portable-client
examples compile unchanged. A public-API-only C++ client adds the controlled
traffic cases; it includes no private SDK or vendor header. Native Go drives
the pinned independent peer and requires 57 named test identities in each
configuration, including inline and worker engine modes, without skipped cases.
The runner retains commands, source configuration, compile modes, archive and
client hashes, peer binary hash and named results. Runtime tests bind evidence
to the exact consumer bytes they execute.

The matrix covers four inner/outer family combinations, IPv6-only profiles,
minimum/aligned/maximum MTUs, 65,536 exact TCP bytes, FIN/EOF, empty and boundary
UDP, oversize refusal, short-buffer consumption and wrong-source filtering.
Peer TCP and UDP SHA256 receipts must match independently generated patterns.
A local transparent UDP path measures actual encrypted lengths and drops frames
above its finite outer IP budget. Fitting cases require the exact padding/MTU
boundary and zero drops. Undersized IPv4 and IPv6 padding-edge paths require
real drops and finite UDP/TCP timeouts, without ICMP or host route changes.

Controlled DNS verifies A/AAAA, malformed/cyclic replies, truncation, short result
storage, wrong-source injection, aliases, denied destinations and the original
hostname retained for the application's TLS identity checks. Datagram controls
cover loss, duplication, reordering and old-tuple late replies while TCP advances.
A peer service that accepts without reading induces actual TCP backpressure.
Interruption tests observe direction admission via `WGC_BUSY` before close and
require both pending TCP and UDP operations to settle. C/C++ application controls
reject wrong keys, absent resolvers and denied redirects.

TLS stays in the application. This runner does not build the optional OpenSSL
fixture; report its availability and coverage separately. The existing Linux
OpenSSL fixture remains unchanged. These local native traffic checks do not
replace independent application egress or resource qualification.

## Independent reference peer lifetime

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\interop-peer.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\peer candidate' -GoProxyDirectory 'C:\verified Go proxy'
```

This native Go runner preserves `tests/interop/go.mod` and `go.sum`. It verifies
the offline modules and builds the pinned wireguard-go/gVisor peer from current
source. It needs no Python, driver, privileged setup or production SDK linkage.
The Go executable has no MSVC Debug/Release selection; SDK configurations keep
their separate gates. The retained binary hash must match the test-built peer.

Provisioning uses anonymous pipes: `generate-pipe` writes the synthetic pair
only to a captured pipe, and `-input -` reads one bounded JSON line from stdin.
Windows refuses credential files rather than treating POSIX modes as ACLs.
`-control-stdin` keeps that pipe open for server lifetime; a byte requests stop
and EOF handles parent loss. Unix protected-file and signal-based operation
remain available. Readiness contains public fixture endpoints only. TLS fixture
signers stay in memory; the Windows directory check permits only a real directory
for the emitted public certificates.

The runner requires 23 named Go identities, including twelve subprocess cases:
three good launches (ephemeral, fixed and explicitly advertised ports), matching
PSK, wrong key, PSK mismatch, parent EOF, forced
termination, silence, bind failure before readiness, malformed pipe input and
broken provisioning. Good probes authenticate and exchange inner TCP and DNS.
Every owned child has a deadline and kill/reap cleanup; normal exits must finish
gracefully. IPv4 and IPv6 wildcard listener rebinding checks follow each reaped
server, matching the reference peer's actual bind scope. The startup conflict
fixture reserves that same wildcard scope without sending traffic; test datagrams
still target loopback only.
Diagnostics distinguish malformed credentials from missing readiness. Keys stay
out of arguments, environment, files and retained logs. A fixed-port request must
match the actual bound port even if automatic peer startup retries after a bind
failure; an occupied requested port never publishes readiness. These peer-lifetime tests
do not establish Windows SDK traffic or application egress qualification.

## Private COFF archive probe

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\coff.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\coff candidate' -InputDirectory 'C:\verified inputs'
```

This isolated Debug/Release probe uses the locked dependencies and native MSVC
librarian. It maps vendor definitions and matching first-party references after
compilation, using PowerShell's bundled C# compiler. Vendor and CRT headers stay
unchanged. The transformation appends COFF string-table names and changes only
symbol-name fields and the string-table length. Symbol indices, relocations,
section contents, COMDAT auxiliaries, CRT imports and security metadata retain
their original bytes. Ordinary x64 COFF and the verified bigobj format are
supported; import objects, LTCG and unhandled symbol-bearing directives fail.
The exact MSVC `__isa_available_default` zero selectany fallback and its exact
`/alternatename` token remain shared compiler metadata; lookalikes fail.

The flat `.lib` contains individually named vendor and consumer objects, with
every member audited against its source bytes. Its target declares `ws2_32`,
`synchronization`, `advapi32` and `uuid`; the static CRT still imports Windows
system DLLs. C17 and C++20 consumers link the bundle with an application archive
that deliberately defines `wg_init`, `lwip_init`, `sodium_init` and `sys_now`,
in both archive orders. Both inline and worker modes run the accepted memory
callback/teardown fixture, raw-stack layout, buffer and timer checks.

Thirteen named CTests run twice per configuration. Native link controls require
ordinary linking/running to succeed, then require missing-member, unisolated
vendor collision and mixed-CRT links to fail for their expected causes. Format
and inspection controls reject duplicate/nested/mutated members, wrong machines,
CRT mismatches, mapping leaks, unexpected DLLs and host socket/resolver helpers.
Each repeated control run retains fresh scratch. The runner captures member,
symbol, directive, import and link-map evidence with object/library/client
hashes; ordinal Winsock imports require a hash-bound native System32 export
observation. This qualifies the isolated link contract; full SDK operation and
application egress remain separate gates.

## Connected outer UDP socket probe

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\udp.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\udp candidate'
```

The isolated UDP probe builds the private Winsock backend with the accepted
runtime in Debug and Release. Twenty-five named cases cover numeric IPv4/IPv6 loopback
peers, ephemeral ports, complete sends through 65,507 bytes, invalid endpoints
and lengths, immutable peers, moves, repeated close/reopen and 250 handle-counted
ownership cycles. A pre-existing application socket exchanges data after SDK
cleanup. Each socket owner balances its own Winsock reference; it never shuts
down an application-owned socket or adopts its startup reference.

A separately compiled test library injects allocation, startup/version, socket,
IPv6 option, nonblocking, bind/connect, local-port and send failures. It checks
startup/cleanup and socket/close balance, noninheritance, absence of overlapped
I/O, backpressure, short sends and interrupted sends. A test-only observation
of the created socket verifies that Winsock filters a second loopback sender
for both families, then accepts the configured sender. The ordinary backend
has no injected entry points. Tests never use host DNS or non-loopback endpoints.

Receive uses one noninheritable manual-reset readiness event with
`WSAEventSelect`, synchronous nonblocking `recvfrom` and owned bounded staging.
There is no overlapped request or completion buffer to drain. Complete messages
win over expiry; sticky cancellation wins over both. Short caller buffers,
empty frames and oversized/native-truncated frames consume the whole message
and preserve caller bytes. Native socket/wait/clock failures remain failed
calls, rather than consumed-frame results. A real closed loopback port exercises
the connected UDP ICMP error. Close follows cancellation and joined operations.

The controlled cases observe native wait entry before canceling, hold wait
returns across 64 readiness/cancellation races, and cancel a frame after native
receipt but before copying from staging. An injected exception with both actors
held proves gate release and waiter/actor joins on failure. Expired-deadline
readiness and 128 spurious wakes exercise precedence and bounded blocking.
Five hundred cancel/join/close/reopen cycles leave a real old datagram queued
before close, check that only new data arrives after reopen, record actual
socket/event handle reuse, and require exact warmed handle/thread baselines.
An independent application socket still exchanges after every cycle. All gates
have two-second bounds; CTest also bounds every process. A protected-page case
makes returned caller storage inaccessible while a late packet reaches the old
socket and a new socket receives data after reopen.

The control client uses the portable clock interface and a test-local native
handle owner, keeping backend inline definitions solely in the consistently
injected library. Its clock-failure regression verifies that a failure reaches
the linked UDP receive, preserves caller output, and permits healthy timeout
and real-data recovery. Peer, gate and fixture Win32 calls are not intercepted.

The runner requires every named case without skips and retains source/binary
hashes, exact commands, JUnit, tool environment and inspection logs. It checks
x64 COFF, C++20, matching static CRT and imports restricted to KERNEL32 and
WS2_32. These Windows system DLLs remain required with the static CRT. The
production build still selects Linux; this probe does not qualify the SDK.

## Native runtime primitives

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\runtime.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\runtime candidate'
```

The isolated runtime probe builds the private Windows clocks, threads and mutexes
in Debug and Release. Twenty-seven named cases check Unix FILETIME conversion (including
pre-epoch normalization), overflow-safe QPC conversion, finite upward-rounded wait
intervals, delayed scheduling, shared monotonic epoch, worker exception containment,
self-join rejection, move/RAII ownership, mutex contention and 500 teardown cycles
with an exact warmed process-handle baseline. Four cases inject allocation,
clock, event and thread creation/join faults through a separately compiled test object;
the ordinary backend has no test hook. The self-join gate has a bounded worker
wait and releases/joins on failure. CTest bounds every case.

Events use a coalescing atomic pending bit and an auto-reset native wake.
Cancellation owns a persistent manual-reset event; its atomic request flag wins
over readiness and deadline expiry. The kernel retains wakes across registration,
and each bounded native wait recomputes from the original absolute deadline.
The five portable non-UDP contract cases run unchanged against the normal backend.

Controlled tests observe entry to native wait, then exercise signal publication,
cancellation during wait and cancellation of eight simultaneous event waiters.
Sixty-four races hold the native wait return until both gated signal/cancel actors
settle, require cancellation and retain the signal for a fresh token. An injected
exception while both actors are held checks release/join cleanup. Other cases hide
128 synthetic spurious wakes, prove the following idle wait blocks, and coalesce
2000 signals. One thousand cancellation/join/destroy cycles require exact warmed
handle and process-thread baselines after each cycle. Logs retain measured latency,
deadline lateness and zero held/in-flight operations. Gates have two-second bounds,
cleanup releases gates and cancels before joining, and CTest bounds every process.
Only the separate test library and clients intercept native calls.

The runner requires all twenty-seven identities in each configuration and retains source
and binary hashes, compile commands, JUnit, tool environment and dumpbin evidence
for x64 COFF, matching static CRT and base Windows imports. UDP behavior is separate
work. Production selection still requires Linux.

This isolated probe checks prerequisites; it does not build or qualify the SDK.
Production target selection still requires a supported Linux target.

From a fresh, noninteractive **64-bit PowerShell 7** process on
Windows x64, run the following from the source directory (spaces are supported):

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\ci\windows.ps1
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\environment.Tests.ps1 -Native
```

`ci/windows.ps1` finds the latest complete C++ installation using the Visual
Studio Installer's `vswhere.exe`, activates `VsDevCmd.bat` with x64 host and
target arguments, and checks compiler, librarian, linker, binary inspector,
CMake, its sibling CTest, Ninja, SDK headers and x64 SDK libraries. It reports their selected paths
and versions as JSON, reading numeric file-version metadata for MSVC tools and
using `--version` for CMake, CTest and Ninja. It requires MSVC 19.28 or later,
CMake and CTest 3.21 or later (for CTest JUnit output), and
Ninja 1.10 or later; later ABI probes must verify actual language and CRT behavior.
Install missing prerequisites separately. The entry point changes only its own
process environment; it installs nothing and makes no machine-wide changes.
Use the host's approved execution policy. Yoga permits the PowerShell 7 route
under its existing RemoteSigned policy; Windows PowerShell 5.1 blocked script
execution and is unverified. The probe does not change or bypass that policy.

Failures exit nonzero with a `WGC_WINDOWS_*` diagnostic before any build.
For example, `-TargetArchitecture x86` is rejected. An incompatible SDK or a
missing tool fails too; GNU `link.exe` cannot satisfy the linker check. Reports
contain only the named toolchain fields, never an environment dump. Keep the
source and tools trusted: Visual Studio's setup script is executed locally.

The tests need no Pester installation. Without `-Native` they exercise only
validation using temporary files, on PowerShell for Windows or Linux. They
cover missing tools, wrong host/target, shadowed linker, missing/stale SDK,
paths with spaces, rejected CMake/CTest 3.20, missing or unrelated CTest,
exact version arguments and PE version metadata without
executing MSVC help. `-Native` additionally runs the real entry twice in separate
clean child shells. Put the **project itself in a path with spaces** for the
native run. Its child shells clear the developer environment and restore
Visual Studio's pre-activation PATH when available, retaining standalone tools
installed on the ordinary user PATH.
Exit zero plus fixture checks on Linux is not evidence of native tool readiness.

## Standalone LLP64 ABI probe

From the same source tree on Yoga, choose an absolute, new scratch directory:

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\abi.Tests.ps1 -WorkDirectory 'C:\owned scratch\abi candidate'
```

This builds the unchanged public header as C17 and C++20 with a test-only C++20
static library, separately in Debug (`/MTd`) and Release (`/MT`). Both clients
check a round trip through fixed-width fields and pointers; compile-time checks
cover all public structure offsets, sizes/alignment, constants and `__cdecl`
function types. The library uses C++ allocation and exception containment.
It implements only `wgc_abi_exchange`, never the production API. It performs no
networking and links no vendor code. It makes no production Windows support claim.

The runner retains verbose build logs, compile commands, CTest JUnit output,
binary SHA256 values and raw `dumpbin` headers, directives and imports. It
requires both named clients to execute in each configuration and an independent
x64 machine observation for the library and each client. Static runtime
directives must match the configuration; imports are restricted to `KERNEL32.dll`,
the Windows process, memory and other base APIs needed by the static CRT. A
static CRT executable still depends on Windows system DLLs. Any other import
keeps this small probe's inspection gate open for investigation.

Three direct compiler controls must fail with their expected diagnostics and
produce no object: the actual Hostx64/x86 compiler (`WGC_ABI_TARGET`), `/Zp1`
packing (`WGC_ABI_LAYOUT`), and `/MD` (`WGC_ABI_CRT`). A missing x86 compiler
fails this control instead of skipping it. The scratch directory must be new;
existing directories are rejected so prior binaries cannot satisfy the run.
Compiler caching is bypassed for these toolchain diagnostic probes.

On Linux, `pwsh -NoLogo -NoProfile -NonInteractive -File
tests/windows/inspection.Tests.ps1` exercises 19 synthetic inspection cases,
including wrong/mixed COFF machines, wrong CRT and unexpected imports. These
fixture passes do not establish native binary properties. The standalone CMake
project also rejects Linux and cross compilation; production build selection
and the public header remain unchanged.

## Locked static sodium probe

Transfer the three archives named in `deps.lock` separately from the required
source files and verify their hashes on Yoga. From the transferred source tree:

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\sodium.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\sodium candidate' -InputDirectory 'C:\owned scratch\inputs'
```

The new absolute work directory must not exist. The runner uses the selected
x64 developer environment and the archive's unchanged VS 2026 static project
(`v145`, `DebugLIB` and `ReleaseLIB`). It selects no DLL project, package manager,
download or system sodium. The standalone CMake entry verifies all locked inputs
before compiler detection or extraction. Each configuration owns a separate
dependency tree; reconfiguration replaces its owned extracts and build stamps.
Unowned trees and inputs inside a replacement tree are rejected by the shared
dependency preparation helper. The installed headers come from that same build,
including the version header generated by upstream's project.

Seven unchanged upstream functional tests run per configuration: ChaCha20-Poly1305,
authentication, generic hash, two scalar multiplication cases, sodium core and
random bytes. Upstream's `cmptest.h` checks runtime assertions and compares output
with the locked `.exp` vectors. This is focused functional coverage, not the
entire upstream sodium suite or an independent cryptographic audit.

Missing, corrupt and stale input controls must fail before extraction. Exact and
case-aliased input paths inside a disposable owned dependency tree must fail
before replacement and preserve every copied input byte. Windows path containment
checks both absolute and resolved paths without case, including archive links;
the shared Linux helper retains its existing filesystem semantics. A modified
extract control forces reconfiguration, a fresh rebuild and a repeated test run.
`dumpbin` checks every observed library member for x64 and the matching static
CRT default libraries. The additional `uuid.lib` directive is permitted explicitly:
the selected Windows SDK headers add it for GUID definitions used by sodium's
Windows support. It is an SDK library; it does not select a dynamic CRT or sodium
DLL. Other unlisted directives still fail inspection. Both initial and rebuilt
sets receive the same seven named tests and library inspection, with separate
JUnit logs and retained copies of their library and executable bytes. The runner
retains command exits, timestamps, logs,
library/test binary hashes and test identities in `evidence.json`; selected
tools remain in `environment.json`. A compatible `ccache.exe`, when present,
is used for CMake-built test programs; the native upstream MSBuild project keeps
its own compiler invocation. This probe does not enable the production Windows SDK.

## Memory-only engine and stack probe

```powershell
pwsh.exe -NoLogo -NoProfile -NonInteractive -File .\tests\windows\engine.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\engine candidate' -InputDirectory 'C:\owned scratch\inputs'
```

This separate CMake entry verifies all three archives before extraction, builds
the same static sodium project, and compiles explicit noisetun core and lwIP raw
IP source lists. It applies the existing hash-bound secure teardown patch; a
CTest control checks its four wipe sites and rejects modified/already-patched
input. No upstream bind, OS TUN, Wintun, UAPI, tunnel helper or cooperative
platform implementation is compiled. Nothing selects this probe as a production SDK.

The pin's `src/platform/wg_platform.h` supplies Windows critical sections, SRW
locks, condition variables, `CreateThread`/join, QPC and FILETIME clock shims.
Its workers use Windows events and `WaitOnAddress` wakeups. The selected native
C17 compiler uses upstream's `/experimental:c11atomics` setting. Endpoint types
remain private Winsock `sockaddr_in`/`sockaddr_in6` values; the selected core
requires Winsock formatting/byte-order helpers, with no socket implementation.
The probe links `ws2_32` and `synchronization` for those native functions and
the sodium SDK dependency `advapi32`. Sodium's unchanged `sysrandom` obtains
Windows entropy through `RtlGenRandom` (`SystemFunction036`). No test entropy
implementation replaces it.

Six named CTests run in each Debug and Release build: C17 and C++20 consumers
each create, start and close the device with inline and worker pipelines;
the raw IPv4/IPv6 lwIP smoke tests buffer allocation/copy/free and a timer;
the final test checks patch integrity. The bridge verifies every required
worker actually started and the requested mode was selected. Each consumer
observes both memory callbacks blocked, then requires cancellation and join
before callback storage closes, over three cycles. No peer or network traffic
is needed by this dependency lifecycle probe. The lwIP clock in this standalone
test is a test-only `GetTickCount64` hook; production runtime qualification is
separate.

MSVC uses the isolated `cmake/windows/lwip/arch/cc.h` adapter before the
shared lwIP port. It retains shared options, entropy and assertion behavior,
and supplies `PACK_STRUCT_BEGIN`/`END` through scoped `pack(push,1)`/`pop`.
The stack's separate layout unit checks sizes, alignment and offsets of the
real IPv4, IPv6, TCP, UDP and ICMP wire structures, restoration of native packing
after the headers, and restoration of a caller's nested packing setting.
Upstream's runtime packing assertion remains enabled in both configurations.

The runner retains verbose build logs, compile commands/source inventory,
JUnit identities, four archive and three executable hashes, `dumpbin` output
and three linker maps per configuration. It checks every compiled source against
the explicit inventory, target language/CRT settings and prohibited host source
families. Each archive independently requires x64 COFF observations, matching
static CRT directives, symbol observations and its expected library definitions;
each client independently requires x64 COFF and DLL import observations. It
rejects mixed COFF machines, foreign/default dynamic runtimes, unexpected DLLs
and excluded vendor map entries. Each map must also contain the specific bridge
and engine definitions, or the stack initialization and layout definitions.
Static CRT loader imports are expected from the accepted ABI probe; direct
loader references in vendor archives are rejected separately. The permitted
system DLLs are `KERNEL32`, `ADVAPI32`, `WS2_32` and the Windows synchronization
API set. C/C++ clients must import exactly `inet_ntop` and `ntohs` from Winsock;
the stack may import no Winsock helpers. The native SDK imports `ntohs` by
ordinal 15. The runner captures `dumpbin /exports` from the native System32
`WS2_32.dll`, records the DLL/export-log hashes, and requires that exact ordinal
to resolve to `ntohs`. It verifies the DLL hash again after inspection. The
link map must independently identify exactly `__imp_inet_ntop` and `__imp_ntohs`
from `ws2_32:WS2_32.dll`. Missing export proof, another ordinal or function,
duplicate helpers and additional linked helpers all fail. Named `ntohs` is also
accepted with the same exact helper/map requirements. Thirty-seven synthetic
inspection controls run on Linux or Windows with
`pwsh -NoLogo -NoProfile -NonInteractive -File tests/windows/engine-inspection.Tests.ps1`.
These checks qualify only this dependency probe, not full traffic, egress,
resource use, private symbol isolation or the Windows SDK.
