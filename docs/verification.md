# Check for traffic outside the tunnel

The Linux lab runs in a disposable QEMU guest with `-nic none`. It uses
unprivileged TCG, no KVM, disks, host shares or real credentials. Only the
guest observers need tracing and packet capture privileges. Host routes,
DNS, adapters and packages stay unchanged.

Run three checks in order. First prove the observers can spot leaks. Then
test ordinary app traffic. Finally, interrupt the connection and watch how
the app recovers. Results cover the tested executables and configuration.
Repeat with your own app before making a claim about all of its traffic.

## Windows lifecycle qualification

Run the owned loopback workload on a native x64 MSVC host with verified
`deps.lock` archives and the pinned offline Go module proxy:

```powershell
pwsh -NoLogo -NoProfile -NonInteractive -File tests/windows/stress.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\new-stress-run' `
  -InputDirectory 'C:\owned scratch\verified-inputs' `
  -GoProxyDirectory 'C:\owned scratch\verified-go-proxy'
```

The runner builds the complete SDK and separate test consumers for both static
CRT configurations. Its test-only runtime object observes entry into real native
waits; the SDK archive keeps the ordinary backend. It requires 1,000 generations
with three observed pending DNS/TCP/UDP calls per inner family and engine mode,
concurrent close/cancel, quota exhaustion/reuse and an allocation-failure sweep.
Ten startup generations warm the runtime. Each measured generation must restore
the exact handle and tracked C++ allocation counts within two seconds. Every
remaining thread must belong to the warmed set, identified by both native ID and
creation time, and the original main thread must remain present. Windows helper
threads can retire after startup; a lower thread count cannot hide a new thread
identity. The report retains the original set and actual final counts; it does
not revise the baseline. Zero-time waits on synchronized thread handles establish
liveness; process-query failures and unexpected wait results invalidate the
measurement. Close plus waiter joins must finish within one second.
Committed process-private
memory has a separate 16 MiB regression ceiling over the warmed baseline.
`PrivateUsage` measures committed pages, including native/CRT allocator arenas
and thread runtime caches; it is not the glibc live-allocation measurement used
by the Linux test. This conservative fixed allowance covers retained allocator
commit across repeated native thread creation; it does not permit any extra
live C++ allocation, handle or thread, and does not establish an exact vendor
allocation or total-process memory bound. Baseline, sampled peaks, settled/final
counts, thread identities and maximum close/settlement latencies remain in the
sanitized Go JSON log. Each peak field is the largest of one sample per generation,
taken with the three calls pending before the additional close/cancel actor is
created. These independently collected fields are neither simultaneous nor
continuous high-water measurements and can miss shorter or later peaks.

The second consumer reuses `tests/stress/limits.cpp` and its C bridge. It fills
the actual packet ring at 256/257, command storage at both its slot and byte
boundaries, and the compiled vendor pool at 1024/1025 with reuse/free checks.
A test-only lookup gate after real public resolver admission holds 32 lookups,
requires call 33 to return RESOURCE, then releases/joins all calls and checks
slot reuse and unchanged answer buffers. Private vendor references receive the
same audited COFF transformation as the SDK's other contract consumers. Public
UDP quota reuse waits up to two seconds for owner-thread PCB retirement; each
intermediate RESOURCE must clear its output. Retirement attempts and elapsed
time are reported, rather than assuming release synchronously retires a PCB.
Successful retirement and settlement observations must also meet their deadlines.

A deliberately retained event handle and a held thread with a new identity must
be detected, released and joined. A separate pipe-controlled test observes a
successful TCP exchange through an owned loopback datagram relay. The supervisor
pauses forwarding under its send mutex before stopping/reaping the independent
peer, so the client's numeric UDP tuple remains continuously bound. It requires
actual dropped encrypted datagrams from the client's previously observed tuple
after the peer has been reaped. Late peer packets have a separate count and
cannot satisfy that check. It requires exactly TIMEOUT after the original 200 ms
deadline and before one second, and explicit cancel/close within one second.
Before cancellation, terminal status must remain OK; afterward it must show
CLOSED and explicit cancellation. Unrelated errors and close failures fail.
This establishes a controlled silent outage, separately from the native UDP
probe's ICMP/socket-error cases; it does not claim a physical link fault.

The supervisor restarts the peer on its original tuple and resumes forwarding
before reopening through the unchanged relay tuple. Independent byte/hash
receipts distinguish the before/after transfers. A retained historical datagram
handle must reject send/receive before and after the fresh transfer, clear its
outputs and leave its receive buffer unchanged. These checks cover handle and
completion isolation, rather than a complete network replay observation.
Synthetic keys travel only through private
pipes. The tests change no routes, resolver, firewall or endpoint security state.
These are lifecycle and local interoperability checks; Windows network egress
observation remains a separate qualification gate.

## Windows owned egress controls: partial evidence

`tests/windows/egress.Tests.ps1` builds actual synthetic controls with MSVC in
Debug and Release. Supply the same verified archives and offline Go proxy as
the lifecycle runner. `-ControlsOnly` runs the controls without rebuilding the
SDK; the default also builds the SDK and observes 34 protected workloads per
configuration, including successful C17/C++ consumers, denied routes, failed
inner DNS, missing resolver, wrong keys, stopped peer, cancellation and IPv6
outer transport. Across both configurations the expected named Go identities
are 26 controls, six alternate-send checks and 70 protected checks.

```powershell
pwsh -NoLogo -NoProfile -NonInteractive -File tests/windows/egress.Tests.ps1 `
  -WorkDirectory 'C:\owned scratch\new-egress-run' `
  -InputDirectory 'C:\owned scratch\verified-inputs' `
  -GoProxyDirectory 'C:\owned scratch\verified-go-proxy'
```

The twelve controls perform direct TCP, UDP, classic synthetic DNS, child UDP,
owned resolver-worker IPC and refused TCP connections, each over IPv4 and IPv6
loopback. Every exchange has a fresh marker. Independent TCP/UDP/DNS sinks
validate exact request bytes and return an echo or controlled NXDOMAIN response.
Sanitized receipts retain family, source port, marker and byte/hash identity.
No host resolver is called: the resolver worker is a test-owned child receiving
a fixed request through anonymous pipes and sending to the synthetic DNS sink.
It is a controlled delegation fixture, not the Windows shared DNS service.

A native supervisor uses documented debug events for its own just-built image,
controlled descendants and three fixed just-built sibling SDK consumer names.
Sibling copies must match their producer hashes. It checks image identity before continuing
process startup, observes creation/exit and waits for process retirement. Child
handle inheritance uses an explicit standard-handle list. It does not attach
to existing processes, read or write remote memory, patch code, or enable
unfiltered/kernel tracing. Debug events establish process lifetime; independent
ETW events establish the observed socket create/connect/close operations. Fixture
send/IPC fields and independent receipts retain their separate provenance.

The runner requires all selected identities with no skips and one sanitized
report per workload. Native records retain PID, TID, QPC time, socket generation,
return status, family/type/protocol and decoded numeric connect endpoint. Only
the pinned version-zero create/connect/close layouts are decoded. Event bounds,
per-thread API begin/end pairs, process lifetimes, PID filters, footer event counts,
zero reported loss and cleanup must agree. Each protected consumer must have
exactly one successfully connected, retired UDP socket to its supplied peer tuple,
with no observed resolver activity or additional create/connect attempts.
Independent peer receipts verify the successful payloads and failure fixtures.
Altered copies of actual records must reject missing create/close/filter/footer
correlations, loss, off-peer endpoint/type changes and resolver activity.

`qualification.json` always records `qualification: false` and the outstanding
network/OS-resolver observation gaps. Two real alternate-send controls connect
a UDP socket to one owned tuple, then use `sendto` to a different owned sink.
They require an independent receipt at that alternate sink while the native
provider still reports the original connect tuple. This demonstrates that
connect-only policy checks cannot certify every destination. No send provider
or kernel observer with proven safe scope is available in this test path.
`-RequireQualification` fails after saving
the partial evidence, even when every control and functional case succeeds.
An exit-zero control run is not Windows egress qualification. No persistent
provider, resolver, route, firewall, privilege or endpoint security setting is changed;
no non-loopback traffic or unrelated-process data is collected.

`tests/windows/etw-probe.Tests.ps1` retains a single-configuration controls-only
entry point for diagnosis. Both runners require existing session-control rights
and verify the installed provider-name/GUID mapping once. The native observer
uses pinned GUIDs directly and enables only the user-mode Winsock-Sockets,
Winsock-NameResolution and DNS-Client providers. Each enable carries a nonempty
PID filter before the debugger continues an owned process's creation event.
Each process has a separate session whose single-PID filter is never changed;
empty sessions and consumers are prepared before launching the debug chain,
with no enabled providers during that setup. Only synchronous PID-scoped enable
runs at a creation barrier, so slow session setup cannot block the debug pump
or consume a paused child's operational deadline. Parent sessions remain active
when a child starts. All sessions stop and drain
only after every owned process has exited and fully retired, so disabling does
not synchronously call a debug-paused provider. Disable requests are asynchronous;
activation remains synchronous and must succeed before process continuation.
PID filters enable providers only in processes already present at that call;
they do not automatically enable a later process reusing a PID. No AFD/kernel
or shared-service provider is enabled.
Only selected socket fields and schema metadata are retained; packet contents,
query strings and other provider payload fields are omitted. No host resolver
query is deliberately generated, so positive caller-resolver detection remains
unverified; DNS provider presence or initialization records cannot close that gap.
UDP/DNS sinks have a bounded 30-second startup allowance while
provider activation precedes workload execution. It requires zero reported loss
and successful stop/drain. Sanitized QPC phase stamps and durations distinguish
session start, consumer open/start and cleanup; native
network and child-operation deadlines remain unchanged. The probe
does not establish complete per-send coverage, caller DNS controls or
protected-client egress qualification. It writes sanitized reports and always
retains `qualification: false`.

## Prepare the guest

Preparation requires separately authorized downloads. `prepare_lab.py` downloads
Debian trixie amd64 inputs from HTTPS `deb.debian.org` into an owned scratch
directory outside source. `sqv` authenticates InRelease against the existing
Debian archive keyring; the signed SHA256 authenticates Packages.xz, whose
SHA256 and sizes authenticate every selected archive. Distribution identity,
future dates and a supplied Valid-Until are checked. The package manifest
retains versions, hashes, archive filenames, signature evidence and observation
time. It extracts packages into scratch with `dpkg-deb`; it never installs a
package or invokes maintainer scripts. It does not refresh or install host
trust anchors. Missing tools, signature failure or hash mismatch fail closed.

```sh
python3 tests/egress/prepare_lab.py --directory /absolute/scratch/debian
cmake -S tests/egress -B /absolute/scratch/egress-debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DWGC_EGRESS_LAB_INPUT_DIR=/absolute/scratch/debian
cmake --build /absolute/scratch/egress-debug --verbose
ctest --test-dir /absolute/scratch/egress-debug --output-on-failure \
  --no-tests=error -L egress
```

Repeat in a separate Release directory. Set `WGC_EGRESS_LAB_INPUT_DIR` to
register guest tests. Without it only the decoder runs. Builds and tests
never fetch inputs.

Before each run, the runner verifies the signature, index and archive
hashes again. It builds a fresh image and records file hashes, the QEMU
command, control and input digests, and elapsed time.

## 1. Prove the observers can detect leaks

Run the direct controls as UID 1000 with zero effective capabilities.
In the guest, `strace -f` follows each process from exec to exit, including
children and failed connections. A separate privileged tcpdump captures
`any`. Expect loopback and one veth to the sink namespace. Reject any other
client interface.

All 22 controls must show the expected violation.

- **20 socket cases.** Try UDP, TCP, refused TCP, off-port UDP and child
  UDP on both interfaces and both IP families. Match each attempted call
  to a captured marker or failed-connect SYN. Check sink receipts where
  delivery succeeds. Refusal or a wrong port still counts as a leak.
- **2 resolver cases.** Call libc `getaddrinfo` with IPv4 and IPv6 upstream
  DNS. Trace the Unix socket request to nscd, then follow that process to
  the synthetic DNS sink. Match its PID, packets and question receipts.
  NXDOMAIN still generated traffic.

The gate requires capture readiness before every launch, trace completion,
capture stop after every exit, all interface indices and zero kernel capture
drops. Missing trace/capture, loss, a blind interval, missing resolver IPC,
missing child attribution, uncovered adapters and a privileged client are
invalid evidence. Mutations of actual successful guest observations exercise
those rejection paths. A missing observer or any unaccounted packet blocks
qualification.

Both guest and host validate the reduced event evidence. Socket generations
distinguish reused descriptor numbers. Each successful transfer needs its actual
socket, connect and marker event from the expected PID; a refused-connect
control needs its socket and failed connect. A child needs a recorded fork
from its parent and its own send. Resolver IPC must correlate with the same
worker's A/AAAA queries and replies at the exact IPv4 or IPv6 upstream tuple.
All observers must remain alive through client exit and return the expected
cleanup status. Tracer diagnostics, incomplete syscalls, missing process exits,
and disagreement between tcpdump's captured count and decoded records invalidate
coverage. Normal resolver service diagnostics are kept separate from tracer
diagnostics.

Accounting matches exact marker data, DNS question/transaction/type and complete
flow tuples. A familiar service port cannot authorize an extra UDP message, TCP
payload or DNS name. Each DNS query/reply and off-port ICMP quotation must be
individually observed. Negative controls mutate actual event records and inject
extra traffic records, remove individual correlations, and exercise observers
that really exit before readiness or stop. Summary flags cannot substitute for
the underlying sanitized events.

Keep raw traces and packet captures in guest RAM. Delete them after extracting
counts, times, process and interface IDs, and receipts. On failure, stop the
guest process groups. Keep failed reports alongside later successes.

## 2. Check the protected app

Build the [independent peer](peer.md) first. Use only the public header and
current static archive to build the examples.

```sh
python3 tests/egress/package.py --archive /absolute/current/libwireguard-client.a \
  --header include/wireguard_client.h --lab /absolute/scratch/interop-lab \
  --work-directory /absolute/scratch/public-debug --build-type Debug
cmake -S tests/egress -B /absolute/scratch/egress-debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DWGC_EGRESS_LAB_INPUT_DIR=/absolute/scratch/debian \
  -DWGC_EGRESS_PROTECTED_BUNDLE=/absolute/scratch/public-debug/bundle
cmake --build /absolute/scratch/egress-debug --verbose
ctest --test-dir /absolute/scratch/egress-debug --output-on-failure \
  --no-tests=error -L egress
```

Repeat with the Release archive and separate Release directories. Preparation
builds the copied `examples/portable-client` standalone CMake project, audits
source/object/final-executable network call sites, and rejects linked socket and
TLS-networking negative controls without executing them. It builds a separate
test-only coexistence executable. The bundle records source/archive/binary
hashes and exact commands; guest preparation verifies those binary hashes.
No private or vendor include path is available to the copied applications.

The guest runs DNS/TCP/UDP through `portable-client` and certificate-verified
HTTPS through `portable-tls`, each with IPv4 and IPv6 inner profiles and fresh
synthetic peer identities. Every application gets a unique request ID and DNS
name. The independent peer records exact TCP/UDP payload digests, DNS name/type
and service receipts, and authenticated TLS hostname/request-line digests.
Receipts must match the client's family, bytes and verified result. Hostile
proxy variables are set during every protected case.

The ordinary client has UID 1000 and zero effective capabilities. Its only
permitted OS network resource is one connected IPv4 UDP socket to the exact
numeric loopback peer tuple. All thread-attributed socket, bind, connect, send
and receive attempts are checked, including unsupported families and failed
plaintext sends. Writes require socket attribution, an observed file/eventfd
creation, or inherited standard output/error. Descriptor reuse across unfinished
closes preserves the generation observed at syscall entry. Per-send destination overrides are checked even
on an existing socket and even when the syscall fails without emitting a
packet. OS resolver activity, TCP sockets, alternate tuples/families and child
processes fail. Packet observations must match successful client-send hashes
and observed client receives, expected WireGuard framing and the peer tuple.
The independent peer can opt into a test-only adapter around its unchanged
standard UDP bind. A receipt is emitted only after the actual bind send succeeds;
a shutdown drain waits for all in-flight sends and records the final count.
The peer may first close one empty bootstrap bind when its asynchronous TUN-up
event precedes numeric listen-port configuration. Only a zero-send, zero-failure,
fully drained bootstrap lifetime is permitted; no captured packet may use it.
Every inbound datagram must consume one such receipt with matching full frame
hash, byte count, tuple and causal time bounds; duplicate or unattributed packets fail, including during teardown;
clear request/DNS canaries and unexplained traffic fail. The pinned Go peer can
clamp padding at MTU 1420 (1452-byte transport), whereas noisetun can pad to 1424
(1456-byte transport); both observed forms are accounted explicitly.

Late peer datagrams can reach an outer UDP port after its successful close.
A kernel ICMP port-unreachable response is accounted separately only when its
complete quoted payload hash and tuple match one captured peer datagram after
that exact socket generation closed, before the ICMP response. Each triggering
packet can explain one response; missing quotations or timing/hash mismatches
fail. This does not permit any additional application socket or send attempt.

The protected test uses a 16 MiB guest capture ring and complete 65535-byte
snapshots; a truncated or dropped event still invalidates the run. Guest and
host route, DNS, adapter and privilege fingerprints must remain unchanged.
Observer identity, liveness before/after each client, cleanup exits and tracer
diagnostics retain the coverage gate's requirements. Event-level negative
controls remove receipts/correlations and inject failed off-peer sends,
unexpected traffic and missing packets; guest and host validate the evidence.

### Check that unrelated sockets still work

A separate test program uses protected IPv6 TCP alongside an ordinary IPv4
UDP socket. It sends a direct marker before and after tunnel close. The
observers must identify both socket lifetimes and both markers. Only this
control permits those direct sends.

## 3. Test failure and recovery

Set `WGC_EGRESS_RUN_TRANSITIONS=ON` with the verified guest inputs and SDK
bundle to register `egress-failure-transitions`. The table below lists the
required outcomes. All interface faults and power changes stay in the guest.

Run `portable-client --transition SCENARIO --family 4|6 --request-id HEX32`
with the same three provisioning tokens as the normal client. Leave stdin
open. Send exactly `continue\n` at each requested pause, then `finish\n`
and EOF at the last one. Missing, extra or malformed commands fail. The
controller limits each client and gives the VM 240 seconds.

For interface tests use `--outer-lab --outer-family 4|6` with the guest veth
peer at `192.0.2.2` or `fd42::2`. Keep each tunnel pinned to its own tuple.

The library serializes status and control calls. Public status reports OPEN
or CLOSED. The close/cancel case records actual invocation intervals
and requires overlap while the read is outstanding, bounded completion, and
final CLOSED status. It makes no claim that status exposes CLOSING. Terminal
transport errors remain visible in close results; a fault-case cleanup error is
accepted as an expected bounded outcome only with CLOSED status and a matching
independently traced transport errno during the injected fault. Recovery opens
a new validated generation through the same endpoint.

Suspend requires a real guest ACPI `mem` transition, independent SUSPEND/WAKEUP
QMP events and a private process-specific Unix monitor controlling only this
QEMU instance. Client, peer and both observers reside in the offline guest;
there is no external NIC or source of traffic while its CPUs are suspended.
The same observer PIDs and complete send/capture accounting must survive wakeup.
A second private Unix-backed serial channel carries an exact pre/post handshake
with a host-generated per-run nonce. The host acknowledges the pre barrier
before the guest enters ACPI sleep, and the post barrier only after observing
WAKEUP and the guest's return message. Both acknowledgements and QMP events use
the host monotonic clock with bounded intervals; independent guest wall clocks
are never compared with it. The nonce also binds the guest's acknowledged power
operation and ordered healthy observer snapshots. Missing, duplicate, malformed
or mismatched barriers invalidate the run.
Rekey uses 130 seconds of actual periodic protected IPv6 traffic with the
unchanged production timer, independent authenticated-handshake status receipts,
new captured handshake epochs and subsequent matching service receipts. No
clock adjustment, forced shortened rekey interval or simulated handshake counts
qualifies.

The sanitized report contains one row per scenario/family, configuration and
fault boundaries, process-attributed attempts, actual errors/recoveries, observer
health, exact packet/send-receipt correlations, and bounded termination times.
A completed generation permits no further client packet. Late peer/kernel
responses still require the exact causal attribution described above. Removing
individual correlations, required power/rekey evidence or teardown barriers must
invalidate the report. Raw provisioning, traces and captures stay in guest RAM
and are discarded before a successful report is emitted.

| Required case | Inner IP | Outer IP | Required bounded outcome |
| --- | --- | --- | --- |
| Invalid configuration | 4, 6 | 4 loopback | INVALID; no network resource attempt or packet |
| Missing route | 4, 6 | 4 loopback | DENIED; no inner request or outer packet |
| Wrong keys, two attempts | 4, 6 | 4 loopback | TIMEOUT; no authenticated service receipt |
| Failed DNS, two attempts | 4, 6 | 4 loopback | DNS error; only the configured inner resolver queried |
| Denied records, two attempts | 4, 6 | 4 loopback | DENIED; no service connection |
| Peer outage mid-transfer/restart | 4, 6 | 4 loopback | Verified transfer, observed outage error, same-endpoint recovery |
| Interface down/up | 4 | 4 veth | Actual link failure, bounded error, restored protected request |
| IPv6 failure | 6 | 6 veth | Actual link failure, no IPv4 attempt, same-family recovery |
| ACPI suspend/resume | 6 | 6 veth | Actual suspend/wakeup events and protected request after resume |
| Flow saturation | 4, 6 | 4 loopback | RESOURCE at the flow limit, then protected recovery |
| Cancel overlapping close | 4, 6 | 4 loopback | Overlapping calls/read, cancel OK or CLOSED, read CANCELED or CLOSED, final CLOSED |
| Explicit tunnel restart | 4, 6 | 4 loopback | Two validated generations; no client packet during the closed interval |
| Production-timer rekey | 6 | 4 loopback | 131 unique receipts over 130 seconds; new authenticated wire epochs |
