# C ownership and operation contract

The self-contained `include/wireguard_client.h` compiles as C17 and C++20.
`wgc_error_name`, `wgc_config_validate` and open/close/release/cancel/status
are implemented and exported. The error-name function returns a
static ASCII error name through a borrowed pointer; callers never free it.
An unknown error clears that output and returns `WGC_INVALID`.
The validator checks a bounded owned configuration copy, wipes it and returns;
it creates no tunnel and makes no readiness claim. A configured resolver must
pass the same inner destination policy used for future flows.
Numeric IPv4/IPv6 TCP dial/read/write/shutdown-write/cancel/release are implemented.
Connected numeric IPv4/IPv6 UDP open/send/recv/cancel/release are implemented.
Bounded A/AAAA resolution uses the configured inner resolver. Linux x86_64 is
the only supported client target.
The TCP, DNS and engine release gates in `dependencies.md` remain blocking.

## Values and failure results

`wgc_error` is an int32 value: 0 ok, 1 invalid argument, 2 busy (process tunnel
slot or same-direction operation occupied), 3 policy denied, 4 unsupported,
5 timeout, 6 canceled, 7 closed/orderly stream EOF, 8 peer reset, 9 DNS failure,
10 too large/short datagram or answer buffer, 11 resource exhaustion, and
12 internal failure. These values never contain errno, vendor or exception
codes. Errors never select a host connection or host resolver.

Address octets are in network order; all other numeric fields are host order.
Only library families 4 and 6 exist. IPv4 tail octets and endpoint reserved
fields must be zero. These structs are in-process ABI values, never wire
encodings; padding and pointer values must never be serialized. Buffers use
`size_t` for local memory only, with checked conversions before narrower stack
or packet sizes. No OS descriptors, vendor objects, STL types or allocators
cross the ABI. Config size/version must equal `sizeof(wgc_config)` and
`WGC_ABI_VERSION`; status callers supply the corresponding size/version.
Unknown sizes/versions return unsupported. No prefix policy or omitted family
ever enables direct access. Key/address/prefix storage is copied during open;
the caller may wipe/reuse it after return. Keys are binary, never strings.
There are no executable hooks, hostnames for bootstrap, or custom transports.

All valid fixed-layout output locations are reset before validation or resource
acquisition: handles NULL, byte/answer counts zero, endpoint payloads zero.
For `wgc_status`, the caller must first provide at least a readable/writable
size/version header (eight bytes); size truthfully describes writable storage.
The implementation validates that header and claimed size before touching any
payload. A short size, unknown layout size or unknown version returns unsupported
with the entire supplied storage unchanged. It never writes beyond the claimed
size or attempts to reset an unknown layout. Only after recognizing the exact
supported size/version does it clear the status payload, preserving size/version,
before validating the handle or doing work. Error results never expose a
partial handle. Byte buffers stay unchanged on failure. Output locations must
not overlap each other or any input/buffer. Null with nonzero length is invalid.
The caller supplies readable/writable live storage for each claimed range.

Stream writes may succeed with fewer bytes accepted; ownership of that prefix
has transferred to the library. A caller retries only the remainder. Reads
and writes complete at their first positive transfer; they never report an
error after transferring bytes in that call. A timeout/cancel before transfer
has zero count; cancellation is checked before committing the transfer. Reads
return available bytes; EOF returns closed with zero bytes after buffered data
is drained. A zero-length read/write is invalid. Success reports a positive
count. UDP sends are atomic including valid zero-length inner datagrams; short
receive buffers consume/drop the whole datagram and return too large with
the required byte count and cleared source, the sole exception to zero failure
counts. They never deliver a truncated datagram. Inner zero-length messages
are distinct from the private outer transport, which carries nonempty frames.
UDP receive permits zero capacity and a NULL buffer for an empty message;
a nonempty message then follows the same too-large rule.
Resolve is synchronous, returns A/AAAA addresses without ports in caller
storage, and has no partial result on failure. Too small an answer capacity
returns too large and zero count. Capacity zero is invalid. Results require
destination policy checks again at dial/send; an answer grants no permission.

## Operation signatures

Timeouts are relative unsigned monotonic nanoseconds measured from call entry.
Zero checks ready state once and never waits; UINT64_MAX is the largest finite
duration, with checked saturating conversion to the private absolute deadline.
Wall-clock changes never reset or extend waits. Cancellation takes precedence
over readiness, and readiness over timeout at the observation point. Deadlines
bound waiting; they do not imply successful delivery to a peer. Concurrent
close/cancel wakes pending calls. Calls admitted before close settle before it
returns. No callbacks into application code occur.

```c
#include "wireguard_client.h"
#ifdef __cplusplus
extern "C" {
#endif
wgc_error wgc_open(const wgc_config *config, wgc_tunnel **out);
wgc_error wgc_close(wgc_tunnel *tunnel);
void wgc_release(wgc_tunnel *tunnel);
wgc_error wgc_cancel(wgc_tunnel *tunnel);
wgc_error wgc_status(wgc_tunnel *tunnel, wgc_tunnel_status *out);
wgc_error wgc_resolve(wgc_tunnel *tunnel, const char *name, size_t name_size,
                      uint32_t family, wgc_address *answers, size_t capacity,
                      size_t *count, uint64_t timeout_ns);
wgc_error wgc_dial(wgc_tunnel *tunnel, const wgc_endpoint *destination,
                   uint64_t timeout_ns, wgc_stream **out);
wgc_error wgc_read(wgc_stream *stream, void *buffer, size_t capacity,
                   size_t *count, uint64_t timeout_ns);
wgc_error wgc_write(wgc_stream *stream, const void *buffer, size_t size,
                    size_t *count, uint64_t timeout_ns);
wgc_error wgc_shutdown_write(wgc_stream *stream, uint64_t timeout_ns);
wgc_error wgc_stream_cancel(wgc_stream *stream);
void wgc_stream_release(wgc_stream *stream);
wgc_error wgc_udp_open(wgc_tunnel *tunnel, const wgc_endpoint *destination,
                       wgc_datagram **out);
wgc_error wgc_udp_send(wgc_datagram *flow, const void *buffer, size_t size,
                       uint64_t timeout_ns);
wgc_error wgc_udp_recv(wgc_datagram *flow, void *buffer, size_t capacity,
                       size_t *count, wgc_endpoint *source, uint64_t timeout_ns);
wgc_error wgc_udp_cancel(wgc_datagram *flow);
void wgc_udp_release(wgc_datagram *flow);
#ifdef __cplusplus
}
#endif
```

Open accepts one static local address per configured family, in either order,
including IPv6 alone. Inner and outer families are independent. An omitted
inner family is denied for TCP and UDP before stack allocation. The numeric
outer peer may use either family. All validated configuration, including keys, is copied
before startup. Owner starts with the transmit gate closed; the checked outer
UDP bind, configured device and required workers precede opening that gate and
publishing the handle. A failed open unwinds acquired resources and publishes
NULL, without fixture coordination.

`wgc_tunnel_status` is exactly 40 bytes on the supported ABI. Existing state,
terminal-error and byte-counter fields retain offsets 8, 12, 16 and 24.
The appended uint32 `authenticated` (offset 32) is one after a successful
handshake observed in this tunnel generation, otherwise zero; `reserved`
(offset 36) is always zero. OPEN means local readiness, not authenticated
connectivity. Authentication is historical, not a current reachability or
liveness promise: a silent/wrong-key peer never sets it, and later network
loss does not clear a prior handshake. Counters are the engine peer's sanitized
TX/RX byte snapshot, including protocol overhead; they are not app-delivery
acknowledgments. Close preserves the final available snapshot. Callers must
provide the exact current size/version; the earlier 32-byte status layout,
short/unknown sizes and unknown versions are rejected without any writes.

Cancel closes transmit admission and wakes both engine adapters without freeing
their contexts. It is sticky and appears as canceled in status; the caller must
still close to join workers and release the process slot. Status and control
calls serialize internally. Closed references may coexist with a new tunnel;
status stays tied to their original snapshot. Release requires quiescent caller
references and finishes cleanup when explicit close was omitted.
Close serializes secret erasure with other control calls and releases the live
process slot only after workers, owner state and owned keys are gone. A terminal
transport error is retained through cancel and close, including unexpected
closed from a live bind; deliberate cancellation remains a distinct sticky
canceled result in status. Repeated close returns the same terminal error
without repeating cleanup or key erasure. Closed handles retain status storage,
with no tunnel descriptors, workers or keys. No automatic reconnect occurs;
the host cancels/closes and explicitly opens a new validated configuration.

Open reserves the sole live tunnel slot only for a fully validated configuration
and publishes a handle only after complete startup. Close shuts admission,
cancels outstanding calls, joins workers and releases transport resources;
it is idempotent on a live closed handle and returns the terminal cleanup error
if any. That error cannot justify fallback. Status remains available until
release. Closed tunnel references can coexist with a new live tunnel but cannot
reach it. Flow handles retain their parent internally until flow release.
Tunnel release always performs close, even while flow references retain its
storage. It joins workers, wipes keys and frees the process slot before returning;
retained streams then return closed and retain only their closed parent storage.
Tunnel close invalidates their operations and wakes waiters; their storage
remains valid until their own release. Flow cancel is sticky and aborts both
directions, wakes waiters and prevents new operations. Tunnel cancel requests
sticky cancellation of all pending/new work; explicit close completes cleanup.
Shutdown-write orders FIN after accepted bytes and preserves stream reads;
it shares write-direction admission and is idempotent after success. The first
queue-locked request permanently rejects later writes, even if its wait times
out; retry shutdown-write to observe completion. A zero/finite timeout before
queue admission records no request. Success means FIN entered the stack send
queue behind all accepted bytes, not that the peer acknowledged it. Deferred
allocation retries on sent/poll or the stack close-pending timer. Cancellation
or reset wins before a ready observation and wakes either direction. A timeout
does not retract already accepted bytes or an admitted half-close request. Each UDP flow has one immutable checked remote tuple and one ephemeral
inner port; it accepts replies only from that tuple. It is not a listener.
Send uses that tuple and always enforces the inner policy.

Each successful open/dial/udp_open gives exactly one caller-owned reference.
There is no public retain operation: share a borrowed pointer only while its
owner guarantees lifetime. One reader and one writer per flow may overlap;
second same-direction calls return busy. Resolve/status calls may overlap;
control close is serialized. Cancel may race use, but release never races any
use, close, cancel or another release. After workers/callers settle, release
destroys exactly that reference and is nonthrowing. NULL release is harmless;
other NULL handles return invalid. Release performs final close/abort if needed,
but explicit close reports observable cleanup errors. Never reuse a released
pointer, even to close again. No allocation is freed by a foreign allocator.

## Ownership example (also compiled)

The caller owns config storage, both returned references, and the payload.
Write may accept only a prefix even when successful. The stream retains the
tunnel until released; this example explicitly releases it first.

```c
wgc_error ownership_example(const wgc_config *config,
                            const wgc_endpoint *destination,
                            const uint8_t *payload, size_t size) {
    wgc_tunnel *tunnel = NULL;
    wgc_stream *stream = NULL;
    size_t accepted = 0;
    wgc_error result = wgc_open(config, &tunnel);
    if (result != WGC_OK) return result; /* tunnel remains NULL */
    result = wgc_dial(tunnel, destination, UINT64_C(1000000000), &stream);
    if (result == WGC_OK) {
        while (accepted < size) {
            size_t count = 0;
            result = wgc_write(stream, payload + accepted, size - accepted,
                               &count, UINT64_C(1000000000));
            if (result != WGC_OK) break; /* earlier prefixes stay accepted */
            accepted += count;
        }
        if (result == WGC_OK)
            result = wgc_shutdown_write(stream, UINT64_C(1000000000));
        wgc_stream_release(stream); /* no other use remains */
    }
    {
        wgc_error cleanup = wgc_close(tunnel);
        if (result == WGC_OK) result = cleanup;
    }
    wgc_release(tunnel);
    return result;
}
```

Swift/JNI adapters own these same references outside the core and copy their
managed buffers when required. They must coordinate release with active calls;
no UI thread or global process hooks are required. Future platform qualification
is described in `porting.md`; native peer/leak evidence is still required.

## Connected UDP

UDP open creates and binds a private raw-stack PCB on the owner before
publishing its handle; it does not wait for a handshake or send a datagram.
Each immutable remote tuple gets a distinct ephemeral inner port, including
two flows to the same remote. A successful send copies one complete message
into that flow's owned queue, without promising peer delivery. Send admission
checks the configured MTU before copying: IPv4 payload is at most MTU minus
20 IP and 8 UDP bytes (548–1392 bytes with the current MTU range). IPv6 uses
MTU minus 48 bytes. Fragmentation remains disabled. The owner uses
connected UDP and the packet policy
accepts only matching replies after that flow has sent traffic.

Each generation has at most 32 UDP contexts with eight fixed message entries
per receive queue and per send queue. Each entry holds up to 1392 bytes plus
length and sender metadata. Retained closed/canceled handles keep their quota
until release. Empty messages occupy an entry too. Receive copies/consumes one
entry; short buffers consume/drop it, preserve caller bytes and return only the
required count with zero source metadata. A zero-capacity receive can consume
an empty message successfully. One sender and one receiver may overlap, with
same-direction competitors returning busy. Caller queue waits retain the
original monotonic deadline; a zero timeout checks once. Close cancels waits,
detaches PCBs and packet permissions on owner, and retained handles preserve
only their original generation.

Across all UDP flows, each direction admits at most 128 messages and 32768
payload bytes. These logical queue limits are separate from the fixed backing
storage, the packet rings, TCP and lwIP pools. Empty messages charge one slot.
Both global limits are reserved atomically before a message is copied. Excess
input is dropped whole with sanitized per-flow and total counters; it never
blocks the owner. A zero-time send reports `WGC_RESOURCE` when queue admission
is unavailable; a timed send may wait for quota and returns `WGC_TIMEOUT` at
its original deadline. Neither failure transfers a message. Private snapshots
retain message/byte occupancies, peaks, accepted/submitted/consumed counts,
drop and pressure counts without payload data. UDP loss, duplication and
reordering remain visible to the caller; the adapter supplies no reliability.

UDP source ports increase through 49152–65535 without reuse within one tunnel
generation. Exhaustion returns resource rather than wrapping. Retirement
detaches the callback, removes the PCB and retires packet permission before a
context is released; recycled PCB addresses cannot revive an old context.
Close cancels admitted waits and settles them before destroying manager state.
Retained closed handles cannot access a new tunnel, including one configured
with different keys and an endpoint that reuses the same inner source port.

UDP itself contains no application-message generation identity. If an operator
reopens the same peer identity and exact inner tuple, a delayed reply that the
peer encrypts into the new session after new traffic can be indistinguishable
from a current reply. No finite waiting period proves otherwise. Applications
that need freshness must validate their own request identifiers or equivalent
end-to-end protocol state. Do not treat tuple permission or WireGuard replay
protection as application response freshness. This limit does not permit
queued data or stale callbacks from a retired local flow to reach a new one.

## Resolver transport

`wgc_resolve` accepts exactly one family per call (`WGC_IPV4` for A or
`WGC_IPV6` for AAAA). Names are counted ASCII labels, 1–63 bytes each,
with letters, digits and interior hyphens; total length is at most 253 bytes
plus an optional final dot. Embedded NUL, empty labels and non-ASCII input
are invalid. Convert internationalized names to IDNA ASCII in the caller.
Names are absolute even without a final dot: there are no search domains,
mDNS, hosts-file lookup, host resolver calls or fallback servers.

A name requires the explicit numeric `config.resolver`, admitted by the same
inner destination policy as any flow. An absent resolver returns `WGC_DNS`.
Numeric IPv4 and IPv6 literals bypass DNS, even without a resolver and with a
zero timeout; malformed numeric-looking input is invalid. The requested family
and destination policy still apply. IPv6 scope IDs and embedded IPv4 forms are
unsupported. Leading-zero IPv4 components are rejected.

Each lookup owns a connected inner UDP flow and one classic DNS query of at
most 271 bytes, with a 512-byte response limit and no EDNS;
its transaction uses the locked sodium random generator. Replies require the
exact configured source tuple, transaction, question, type and class. Parsing
checks every section and length, bounds records to 32, follows at most eight
CNAME links in the same response, rejects cycles and contradictory alias data,
and returns at most 16 distinct addresses. Referrals or CNAME targets without
an address in that response return `WGC_DNS`. Malformed replies, NXDOMAIN and
other DNS error responses also return `WGC_DNS`. A TC response, oversized UDP
reply or answer set returns `WGC_TOO_LARGE`; TCP fallback and fragmentation
are not implemented. There are no retransmissions or alternate-server retries.
Internal slot-mutex contention retries before publishing any flow or query,
using one-millisecond private waits capped by the original deadline. Actual
UDP context exhaustion returns resource immediately. At most 32 resolver calls
per tunnel generation may own temporary state; further admission returns resource.
Contending calls own at most 64 additional Linux wake descriptors in aggregate.
One absolute deadline covers slot admission, owner initialization, send and
receive. Close/cancel interrupts its
ordinary datagram waits. No lookup state or TTL cache is shared across calls
or tunnel generations. Output is copied only after the whole result succeeds;
failure clears count and preserves the caller's answer storage.

All returned addresses pass the configured destination policy. They still need
the existing checks at dial/send and packet output. A DNS result is neither a
permission token nor TLS identity: retain the original requested hostname for
TLS certificate and SNI checks. Hostname dial integration and retry qualification
are described below. The upstream lwIP DNS
module remains disabled; the dependency advisory and release gates stay in force.

## Hostname dialing and TLS identity

`wgc_dial_hostname(tunnel, name, name_size, family, port, timeout_ns, out)`
resolves one explicit family, filters every answer, then tries the permitted
candidates in response order. The existing numeric dial admission rechecks
each address, and every emitted packet passes the same netif policy. A
definitive refusal/reset permits the next candidate; timeout, cancellation,
closure, resource exhaustion or other errors end the operation. All-reset
results return `WGC_RESET`. It never tries another family, server or host path.
An omitted family returns denied before any DNS traffic. One absolute deadline
created at entry covers lookup, contention, every candidate and publication;
no retry renews that budget. Lookup/flow state is pinned to the original tunnel
until return. There is no TTL cache or address state to carry across a reopen.

Successful hostname dialing copies the exact original counted input into its
stream handle (at most 254 bytes, plus a terminating NUL). Query normalization
and CNAME traversal do not replace this identity. `wgc_stream_server_name`
returns a borrowed pointer and length valid through stream release, including
after parent close. Pure numeric `wgc_dial` returns NULL/zero metadata; numeric
literals supplied to `wgc_dial_hostname` retain their exact input without DNS.
The caller supplies TLS, selects DNS-name or IP-address certificate matching
as appropriate, retains IDNA responsibility, and uses the requested identity
for verification/SNI rather than a resolved or CNAME target. This metadata
does not implement TLS or certify a peer. Stream release still requires
quiescent caller references; callers never free the borrowed name.

## C++ failure containment

Dial atomically pins its tunnel generation without taking the control mutex.
Slot admission uses nonwaiting mutex attempts and one-millisecond event retries
capped by the original deadline. Close/cancel is checked before each retry, and
expired requests publish no new owner work. Completion expiry uses atomic state
transitions without acquiring a stream mutex, including after an expired wait.
Numeric TCP uses one owner-created/bound PCB per admitted dial. A handle is
published only after the actual connected callback. Refusal/reset, cancellation,
close and the original absolute deadline publish NULL. `tcp_err` is treated as
notification of an already freed PCB. Omitted families and excluded addresses
return denied before any PCB or inner traffic. Host TCP is never attempted.
Dial has one atomic outcome. The connected callback samples the original
monotonic deadline before marking readiness; a callback observed at or after
expiry cannot succeed. Timeout may claim a pending dial, while on-time readiness
wins over timeout. Cancellation/error may claim pending or unpublished readiness.
The dialing caller publishes success with one atomic transition; whichever
final transition wins is immutable. Cancellation that wins before publication
therefore cannot be followed by successful dial completion.
Each tunnel generation budgets 32 stream contexts, including connecting, live
and retained canceled/reset/closed handles. Retirement detaches the PCB on owner
but keeps the context's slot charged until its caller reference is released.
That final release permits reuse at the next dial without an owner timer;
unpublished failures that never started a PCB are reclaimed at admission too.
Failures with a started PCB use the explicit owner wake and cannot be reclaimed
before their callbacks/permission metadata are retired. Each context has a 16KiB receive ring
and a 4096-byte owned write ring: aggregate stream payload storage is at most
512KiB receive plus 128KiB write, separate from metadata, packet queues and
lwIP's fixed pools. The stack has 32 TCP PCBs, 48 TCP segment slots and a 64KiB
heap; these shared limits may cause pressure before the stream storage fills.
Write success commits a copied prefix to that ring, rather than promising stack
acceptance or peer delivery. Owner drains a bounded prefix by available send
space and retries ERR_MEM only after sent/poll callbacks or newly queued data.
Zero-time writes inspect queue readiness without waiting for owner/control or a
held queue mutex. A full/busy queue reports timeout with zero transferred bytes;
timed calls keep their original deadline while waiting for queue space or its
mutex. Reads use the same nonwaiting, deadline-capped queue-lock acquisition,
including reinspection after a wait expires, and leave the buffer unchanged on
a zero-transfer failure. Cancellation is observed before the atomic prefix-ownership commit;
ready queue space wins over timeout at that observation. No owner-side request
survives a timed-out write and accepts its bytes later. Received pbufs are refused intact
when storage is unavailable. After local half-close, closing payload is instead
retained in an owner-held pbuf chain bounded by the effective receive window
and fixed vendor pools, so PCB retirement cannot discard it. EOF waits for
that payload to enter the receive ring and drain. Only consumed bytes receive
`tcp_recved` credit.
Incoming IP uses the independent fixed RX pbuf pool so a full TCP TX heap
cannot starve reception of ACKs. This does not enlarge the configured heap,
stream rings or vendor pools.
Each context also retains fixed implementation metadata, a private mutex/clock,
three event owners and one cancellation owner until its storage is released.
Linux therefore budgets at most 128 retained stream wake descriptors per
generation. At most 32 concurrent factories may wait for a contended slot
mutex; each owns two temporary wake descriptors until it returns, for a further
64 bounded descriptors. Further contending factories return resource exhaustion.
Retained references to a closed generation keep that generation's charged
storage; a newly opened generation has its own budget. Stream release requests
owner-side abort and drops its reference. Retained closed flows cannot reach a new tunnel generation. The
`examples/numeric_echo.c` embedding function exercises the implemented public
calls against a separately provisioned 10.77.0.1:8079 peer.
The public half-close queues FIN behind accepted writes. EOF remains distinct
from reset, and buffered payload drains before orderly EOF.
Functional pressure/reordering/retransmission coverage and the explicit
`TCP_QUEUE_OOSEQ=0` profile do not resolve the TCP security qualification block
in `dependencies.md`.

The real C entry calls the private `boundary::call` guard around its separately
linked operation. `std::bad_alloc` (including derived allocation failures)
becomes resource exhaustion; every other unexpected exception becomes internal
failure. The guard clears valid output locations before the operation and on
every error, including explicit routine errors after partial output. No exception
text, secret data or native error value enters diagnostics. Versioned output
headers must be validated before supplying a payload reset to the guard.

The private callback guard returns an integration-supplied integer error and
signals the owner with the same mapped cause. The worker guard signals that
owner before returning normally to the runtime thread trampoline. Failure sinks
must be nonthrowing: atomically latch the first cause, stop admitting affected
work, request cancellation and wake waiters. They must retain callback contexts
until workers have joined. Guards borrow callables by reference and acquire no
resources themselves; all fallible acquisition belongs inside the operation.
Release, output cleanup and destructors remain nonthrowing; explicit close is
the future observable cleanup-error path. None of these failures opens a host
connection or invokes host name resolution.

The C17 fault harness links the exact production API object against a private
operation double; the shipped archive links only the real operation. It injects
allocation, standard and non-standard exceptions before each of three resource
acquisitions and after an ownership move, and also checks explicit error returns.
Callback/worker doubles run on actual Linux runtime threads, using a poll
observer to establish a blocked waiter before each fault. They verify the mapped
cause, exact cleanup counts, live callback context through join, cancellation
completion, rejection after failure, and cleanup when the test aborts while work
is held. Test-only linker guards reject socket/resolver/direct-syscall calls and
have an independent positive interception control. Symbol checks verify the real
C export and exclude doubles/hooks from the archive. This is bounded API/link
evidence, not syscall confinement or real vendor callback qualification. Repeat
these failure cases on each actual adapter callback/acquisition as it lands;
this step publishes no tunnel, flow, resolver or worker API.

## Validation and owned configuration

`wgc_config_validate` accepts only the exact size/version in the header. The
caller provides at least eight readable header bytes; size must truthfully
describe the storage. The validator copies that header before reading fields.
Short/unknown layouts and extensions (including executable hooks) return
unsupported without reading their payload. No hook or transport callback exists
in the supported layout. Nulls, malformed fields and backend-invalid keys return
invalid; allocation exhaustion returns resource and unexpected exceptions return
internal. Every failure publishes no snapshot or handle.

Keys are exactly 32 binary bytes, with nonzero private and peer keys. An optional
PSK is either NULL/zero length or a nonzero 32-byte value; conflicting lengths
and pointers fail before reading key bytes. The local-address array has one or
two entries, at most one per family; allowed prefixes have 1–256 entries. Counts
are checked before dereferencing or size arithmetic. All snapshot storage is
fixed and limited to 8192 bytes, including normalized CIDRs; one checked heap
allocation owns it. IPv4 prefixes are 0–32 and IPv6 prefixes 0–128. Prefix host
bits are cleared. Every prefix and resolver family needs a configured local
source. Omitted family/prefixes cannot imply direct access. Prefix overlaps and
duplicates are permitted. A well-formed resolver outside those routes returns
policy denied before a snapshot is published; its family must have a local source.

All address fields are binary numeric values, with zero IPv4 tail bytes. Mapped
and scope-dependent link-local IPv6 concrete addresses are rejected. Route
prefixes are checked independently of host bits: reject prefixes wholly inside
`::ffff:0:0/96` or `fe80::/10`, while broader prefixes (including /0) are allowed
in either raw or normalized form. Local, peer and resolver
addresses also reject unspecified, multicast and IPv4 class-E values.
Inner local/resolver loopback addresses are rejected; the outer
peer may be loopback for explicitly provisioned local testing. The peer and
optional resolver require nonzero host-order ports and zero reserved fields.
There is no hostname parser or DNS bootstrap. MTU is explicitly 576–1420, and
at least 1280 when an IPv6 local source is configured. This is the inner IP
packet limit, not a discovered outer path MTU; provision it using the rule below.
Keepalive is 0–65535 seconds, with zero disabled. Static IPv6-only and dual-family
configurations support numeric TCP/UDP through either outer UDP family.
Independent leakage and deployment-specific path qualification retain their separate gates.

### Provisioning the inner MTU

For the locked noisetun engine, an inner packet of N bytes becomes
`32 + 16 * ceil(N / 16)` bytes of UDP payload: 16 transport-header bytes,
the padded inner packet and a 16-byte authentication tag. Padding adds 0–15
bytes and is not clamped to the configured MTU. Add 8 bytes of UDP and 20
bytes of outer IPv4 or 40 bytes of outer IPv6. These are size/layout facts;
all cryptographic processing remains in the unchanged dependency.

For a known outer **IP** path MTU P and fixed outer IP header H, choose:

```text
inner MTU <= min(1420, 16 * floor((P - H - 40) / 16))
```

Budget additional outer headers or encapsulation separately. Do not equate
an Ethernet frame size with P. For P=1500, IPv4 can carry the supported inner
maximum 1420 (actual outer size 1484); IPv6 requires inner MTU at most 1408
(outer size 1488). Inner MTU 1420 over outer IPv6 needs P at least 1504.
An inner IPv6 packet cannot use MTU below 1280; that requires at least
1340 outer IPv4 or 1360 outer IPv6 IP bytes. If the provisioned path cannot
carry that minimum, an inner IPv6 configuration has no supported MTU.

UDP payload maxima are MTU minus 28 for IPv4 and minus 48 for IPv6. A larger
send returns too large before copying or transmitting. TCP advertises MSS
`min(1360, MTU - 40)` for IPv4 or `min(1360, MTU - 60)` for IPv6. The send
side also honors the peer MSS; TCP options further reduce segment data as
needed. lwIP calculates these bounds from the configured netif MTU, and the
common output gate rejects any IP packet above it. Fragmentation stays disabled.

There is no automatic PMTU discovery/adaptation guarantee and no separate
public packet-too-big result. A successful UDP send transfers queue ownership,
not peer delivery; a constrained path can drop it. A stream write can similarly
accept bytes before later progress stalls. Supply finite operation deadlines.
When ICMP/PTB is absent or filtered, receive/write waits report timeout at their
original deadline, while close cancels outstanding waits and joins workers.
Neither a size failure nor a timeout selects a host retry.

The private factory returns an immutable, noncopyable and nonmovable snapshot.
Its borrowed `ConfigView` contains spans into owned keys/addresses/prefixes,
not copies of secret arrays or caller pointers. Consumers keep that snapshot
alive through their work. The snapshot fixes internal queue limits at 256
packets and 1MiB; later queue admission must enforce both. Inputs may be wiped or
changed after the call. Caller-owned keys are never wiped by the library.
Library-owned initial key storage, moved-from storage, failed candidates,
successful snapshots and backend temporaries use upstream `sodium_memzero` on
every exit; secret storage cannot be copied through its C++ interface. No key or
derived value is retained in diagnostics, strings or test logs.

The isolated validation adapter uses the exact locked libsodium ref10
implementation table and upstream types. At this pin that table is initialized
statically and never mutated. It preserves the normal backend's return and
zero-result checks through library code; it copies or changes no crypto code.
It avoids `sodium_init`, entropy and mutable dispatch during pure validation.
The ordinary production engine must still initialize sodium and use its normal
dispatch later. This dependency-internal coupling is private and fails to build
if its interface disappears. A lock upgrade requires review of table immutability,
primitive purity, upstream interfaces, failure/zero-result handling and temporary
wiping, followed by parity tests against the initialized public backend. Parity
runs in a separate process from host-operation counters. All existing dependency
security and release blocks remain in effect.

## Inner address policy

The private pure policy consumes the immutable snapshot's network-order values.
A destination or authenticated remote source needs a configured local source in
its family and an explicit matching allowed prefix. An exact configured local
address is required as a transmitted source. Empty routes, omitted families and
excluded addresses return denied. Resolver validation uses this destination
rule too; DNS results will need the same check again before flow creation.

Unspecified, loopback, IPv4 0/8, multicast, reserved IPv4 240/4 (including the
limited broadcast), mapped IPv6, malformed IPv4 tails, unknown families and
scope-dependent IPv6 link-local addresses are denied even under /0. Routes
describe remote reachability, not attached subnets: /31 and /127 endpoints
are allowed unicast, and no directed broadcast is inferred from a route.

`engine_allowed_ips` copies the exact normalized snapshot entries into bounded
caller-owned adapter storage. It inserts no implicit defaults and preserves
overlaps and duplicates for the sole peer. The engine's TX destination and RX
source trie membership agree with the policy for permitted unicast addresses;
the policy additionally rejects the special addresses above. Host endpoint
permission remains separate, including explicitly provisioned loopback peers.
Private packet-envelope checks and bounded flow-permission metadata are also
implemented. Actual flow creation, owner/engine wiring, protocol enablement and
engine startup retain their designated implementation gates; internal permissions
are not exported flow handles.
