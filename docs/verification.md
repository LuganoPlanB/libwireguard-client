# Check for traffic outside the tunnel

The Linux lab runs in a disposable QEMU guest with `-nic none`. It uses
unprivileged TCG, no KVM, disks, host shares or real credentials. Only the
guest observers need tracing and packet capture privileges. Host routes,
DNS, adapters and packages stay unchanged.

Run three checks in order. First prove the observers can spot leaks. Then
test ordinary app traffic. Finally, interrupt the connection and watch how
the app recovers. Results cover the tested executables and configuration.
Repeat with your own app before making a claim about all of its traffic.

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
