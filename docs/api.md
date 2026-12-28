# C API guide

Include `wireguard_client.h` from C17 or C++20. On Linux x86_64 you can open
one tunnel per process, then use it for TCP, connected UDP and DNS. Start
with [configuration](#validation-and-owned-configuration) and the
[ownership example](#ownership-example). See [dependencies](dependencies.md)
for release restrictions.

## Values and failure results

Use `wgc_error_name` to get a static ASCII string. Never free it. An unknown
code clears the pointer and returns `WGC_INVALID`. These signed 32-bit codes
are independent of errno and vendor errors. None triggers a direct retry.

| Value | Meaning | Value | Meaning |
| --- | --- | --- | --- |
| 0 | Success | 7 | Closed or orderly stream EOF |
| 1 | Invalid argument | 8 | Peer reset |
| 2 | Tunnel slot or direction busy | 9 | DNS failure |
| 3 | Policy denied | 10 | Message or result too large |
| 4 | Unsupported | 11 | Resources exhausted |
| 5 | Timeout | 12 | Internal failure |
| 6 | Canceled | | |

Use network order for address bytes and host order for other numbers.
Use `WGC_IPV4` or `WGC_IPV6`. Zero IPv4 tail bytes and reserved fields.
Keep structs in process. Never serialize pointers, padding or local sizes.

Supply live, nonoverlapping input and output storage. A nonzero length
requires a buffer. Failures clear valid handle, count and endpoint outputs
and leave data buffers alone. A short UDP receive reports the required size.

Initialize the eight-byte size/version header of configuration and status
structs with the exact struct size and `WGC_ABI_VERSION`. Unknown layouts
return `WGC_UNSUPPORTED` without changing status storage. For a known layout,
`wgc_status` clears the payload before validating the handle.

## Reading and writing TCP

A successful read or write transfers the first available positive byte count.
Retry only the unwritten suffix. An error transfers zero bytes. Zero-length
requests are invalid. After buffered data drains, EOF returns `WGC_CLOSED`
with count zero. A write accepts bytes into a queue. Only the application
protocol can tell you whether the peer processed them.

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

## Opening, monitoring and closing

`wgc_open` copies the validated configuration and starts the stack with
transmission disabled. It enables transmission and returns a handle only
after the outer UDP bind, device and workers are ready. Failure cleans up
and returns a null handle.

`WGC_STATE_OPEN` means local startup succeeded. Check `wgc_status` for
`terminal_error`. The `authenticated` flag records a successful handshake
since open and stays set after connectivity loss. TX and RX counts include
protocol overhead. They cannot confirm application delivery.

On this ABI, status occupies 40 bytes. State, terminal error, TX, RX,
authenticated and reserved fields start at offsets 8, 12, 16, 24, 32 and 36.
Reserved is zero. The previous 32-byte layout is unsupported.

If the outer socket fails permanently, **cancel explicitly**. A pending
receive can otherwise wait until its deadline. The library never reconnects
on its own.

1. Call `wgc_cancel` to stop new work and wake pending calls. Cancellation
   sticks. Canceling a flow aborts both directions of that flow.
2. Let app tasks finish before releasing their handles. `wgc_close` cancels
   pending work, joins workers, wipes owned keys and frees the process slot.
   It preserves the first terminal failure across cancel and repeated close.
3. Read the final status if needed, then call `wgc_release`. Release also
   closes an open tunnel, but only explicit close reports cleanup errors.
   Old flow handles keep their original storage and cannot access a new tunnel.

### Half-close

Call `wgc_shutdown_write` to queue FIN behind accepted bytes and keep
reading. It shares the writer slot. A timeout before admission changes
nothing. After admission, even a timeout leaves writes permanently closed.
Repeat the call to check completion. Success means FIN entered the send
queue. The peer may still have data to send.

### Sharing handles

Each successful open or dial gives you one reference. Borrow it only while
the owner keeps it alive. There is no public retain call. One reader and one
writer can overlap per flow. A second call in the same direction returns
`WGC_BUSY`. Status and lookup calls may overlap. The library serializes close.

Cancel may race active calls. Release must never race use, cancel, close
or another release. A NULL release is harmless. Other NULL handles are
invalid. Never free library storage yourself or use a released handle.

## Ownership example

The caller owns config storage, both returned references, and the payload.
Write may accept only a prefix even when successful. The stream keeps the
tunnel alive. This example releases the stream first. Release can discard
queued data. If you need confirmation, read the application's response
before releasing the stream.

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

Call `wgc_udp_open` once per remote address and port. Each flow has its own
inner source port, even for the same destination. Opening binds locally
without sending data or waiting for a handshake. Only matching replies after
the first transmission can enter the flow.

- `wgc_udp_send` copies one whole message, including an empty one. The maximum
  payload is MTU minus 28 bytes for IPv4 or 48 for IPv6. Larger messages
  fail before copying. The stack never fragments them.
- `wgc_udp_recv` consumes one message. If the buffer is short, the message
  is lost. You get `WGC_TOO_LARGE`, the required size and a cleared source.
  Buffer contents stay unchanged. NULL with zero capacity accepts empty messages.
- One send and one receive may overlap. Under pressure, a zero-time send
  returns `WGC_RESOURCE`. A waiting send can return `WGC_TIMEOUT`. Neither
  transfers a message. Excess incoming messages drop whole.

Each tunnel allows 32 UDP contexts. Each queue holds eight messages of up
to 1,392 bytes each. Across flows, each direction allows 128 messages and
32,768 payload bytes. Empty messages cost a slot. Closed or canceled handles
count until release. See [resource limits](limits.md) for storage and counters.

Source ports run from 49152 through 65535 without reuse until reopen.
Exhaustion returns `WGC_RESOURCE`. Closing removes callbacks and permissions
before recycling a flow. Delayed, duplicated or reordered replies can still
reach your application. If you reuse the same peer and tuple after reopening,
the peer can encrypt an old reply in the new session. Check an application
request ID when freshness matters.

## DNS lookups

Supply a positive answer capacity. If the results do not fit, the call
returns `WGC_TOO_LARGE` with count zero and leaves the array unchanged.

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

## TCP deadlines and resource limits

A numeric dial succeeds only if the stack reports a connection before the
original deadline. Cancellation or an error can win until the caller receives
the handle. A failed dial returns NULL. Contention retries use at most one
millisecond of the remaining budget at a time.

Each tunnel has 32 stream slots. Connecting streams and retained closed,
canceled or reset handles count toward this limit. Release handles promptly.
Each slot owns a 16 KiB receive ring and a 4 KiB write ring. Shared limits
of 32 TCP control blocks, 48 segment slots and a 64 KiB stack heap can
exhaust sooner. See [limits](limits.md) for descriptor and memory budgets.

With a zero timeout, a full or locked write queue returns `WGC_TIMEOUT`.
A timed-out write cannot accept those bytes later. Reads leave the buffer
unchanged on failure. The stack credits only consumed bytes. A separate RX
pool keeps ACKs moving under TX pressure. During half-close the owner keeps
pending payload until the reader can drain it before EOF.

## Errors at the C boundary

The library maps allocation exceptions to `WGC_RESOURCE` and other unexpected
exceptions to `WGC_INTERNAL`. It keeps exception text and secrets out of
diagnostics. Callbacks and workers report errors to their owner. Callback
storage must outlive the workers. Cleanup and release never throw.

The C17 fault tests inject failures during acquisition and ownership transfer.
They check cleanup, waiter cancellation, worker joins and rejection of new
work. Link tests exclude test doubles from the archive. For process-wide
network checks, see [egress verification](verification.md).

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
packets and 1 MiB. Both limits apply. Inputs may be wiped or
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
rule too. The library checks DNS answers again before creating a flow.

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
The library checks packet envelopes and keeps flow permissions private.
