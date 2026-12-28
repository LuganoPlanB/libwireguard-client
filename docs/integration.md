# Integrating the complete portable client

`examples/portable-client` is a small Linux x86_64 application with named TCP
echo requests and connected UDP messages. The C++ application sends all work
through `portable_client::Network`. Its only network dependency is the public
C API. The separate `c17.c` application includes the public C header and
standard C headers only, compiles with the C compiler, and links with the C++
driver. Neither application has a direct networking option.

| Existing application entry point | Protected application replacement |
| --- | --- |
| `getaddrinfo` | `wgc_resolve` for counted A/AAAA answers, or `wgc_dial_hostname` for a named TCP request |
| `connect` | `Network::connect` → `wgc_dial_hostname`, or `wgc_dial` for an explicit numeric endpoint |
| `send` | `wgc_write`; retry only the accepted prefix's remainder |
| `recv` | `wgc_read`; distinguish EOF, cancellation and timeout |
| `sendto` | `wgc_udp_open` with an immutable destination, then `wgc_udp_send` |
| `recvfrom` | `wgc_udp_recv`; complete message and checked remote tuple only |
| `shutdown` | `wgc_shutdown_write` for ordered TCP FIN; flow/tunnel cancel for abort |
| `close` | Cancel settled application tasks, then stream/datagram release; tunnel close and release |

Call `Network::start` before scheduling work. This example executes tasks
synchronously, so every operation has settled before its flow owner cancels
and releases it. `stop` cancels the tunnel, closes it and reports cleanup errors.
Move-only `Tunnel`, `Stream` and `Datagram` owners provide nonthrowing cleanup
on early returns, failed operations and moved-from destruction. A multithreaded
host must cancel and join its own tasks before release; a smart pointer alone
cannot make concurrent release safe. A closed parent can leave a retained flow
reference, whose operations fail and whose storage remains safe to release.

TCP request uses one monotonic timeout across lookup, dial, partial writes,
half-close and partial reads. The echo response size is exactly the request
size, bounded by the caller's span. UDP sends one whole message and accepts one
whole reply. Errors stop the application and are printed by name, without
credentials or payloads. Retrying must call this same API; do not retry an
unknown partial write from its beginning. There is no host resolver, alternate
family, automatic reconnect or direct retry. Destination policy is checked
for each new stream/flow, even after DNS success.

`--redirect NAME` models a target returned by the host application's protocol
parser after its first successful request. It opens through the same named
stream boundary. An excluded numeric address such as `203.0.113.8` fails with
`denied` and stops before UDP work. This echo demo does not implement HTTP or
automatic redirect parsing. Integrators must bound redirect count, preserve
the logical server identity and recheck every new target; TLS handling is a
separate example qualification step.

## Local demonstration and consumer build

This example intentionally has a fixed, loopback-only lab provisioning profile:
outer peer `127.0.0.1:PORT`, local `10.77.0.2`, inner resolver `10.77.0.1:53`,
allowed prefixes `10.77.0.0/24` and `198.18.0.0/24`, MTU 1420, and echo services
on port 7007. `lab.example.` resolves to `198.18.0.9` inside the tunnel. It is
not a real credential loader and cannot select a remote endpoint. Provision a
production `wgc_config` offline in the embedding application, including keys,
numeric bootstrap peer, static inner addresses and explicit routes. Full
family coverage needs `0.0.0.0/0` or `::/0`; excluded destinations always fail.

Install the SDK with `cmake --install BUILD --prefix SDK`, then use its exported
package (see [sdk.md](sdk.md)):

```sh
cmake -S examples/portable-client -B /absolute/scratch/client -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PREFIX_PATH=/absolute/SDK
cmake --build /absolute/scratch/client --verbose
```

Use the separately built independent local lab described in `peer.md`. Its
`generate` command creates disposable credentials; its `server` command writes
the numeric loopback port to its private readiness file. Supply exactly three
whitespace-separated fields over standard input: 64 hexadecimal private-key
characters, 64 hexadecimal peer-public-key characters, and the decimal port.
Use a private pipe, never command-line keys or a real user's configuration.
Each key must be one token of exactly 64 hexadecimal characters, and the port
one token of one to five decimal digits. Concatenated fields, extra tokens and
out-of-range ports are rejected. Close the input pipe after the third field.
Run `portable-client` or `portable-c17`. The C++ program accepts
`--no-resolver`, `--timeout-ms 1..30000`, and `--redirect NAME`. Success prints
`result=0`; any failure prints an error and exits nonzero. The C17 example
uses finite per-call timeouts and explicit reverse-order cleanup.
The C++ program also accepts `--family 4|6` (default 4), `--name NAME` and
`--request-id HEX32`. Family 6 explicitly selects inner `fd77::2`, prefix
`fd77::/64`, resolver `fd77::1:53` and UDP echo at `fd77::1:7007`; the numeric
outer bootstrap stays IPv4 loopback. `--name` changes only the tunneled TCP/DNS
target. A request ID is exactly 32 lowercase hexadecimal characters and replaces
the first 32 echo bytes, allowing independent receipt correlation. Defaults keep
the original example behavior; the C17 sample retains its fixed IPv4 profile.
Malformed provisioning prints only `input-error=stdin`, and invalid arguments
print only `input-error=arguments`, prefixed by the program name. These errors
never echo any supplied text. An empty `--redirect` value is invalid.

The `application` CTest label runs source/application-object imports inspection,
strict input-error checks, final executable imports and disassembled call sites,
and an opt-in independent peer lane (set `WGC_INTEROP_LAB_BINARY` as in
`peer.md`). It exercises both applications, RAII early return and move
ownership, absent resolver, a silent unreachable loopback peer, a denied
redirect and uppercase/lowercase HTTP/HTTPS/ALL proxy environment variables.
Peer-side length/hash receipts corroborate TCP and UDP delivery. Synthetic
credentials are deleted and logs are checked for leakage. No host routing,
resolver configuration or privileges are needed. Object inspection distinguishes
application call sites from the archive's single permitted outer UDP adapter.
Final executable socket/bind/connect/send/recvmsg calls must belong respectively
to `wgc::platform::Udp::open`, `open`, `open`, `send` and `receive`; autonomous network or
process imports fail. A deliberately linked direct socket/process caller is
never run and must be rejected by that same audit. Supply `--cpp`, `--c`,
`--negative`, `--objects`, `--source`, `--nm`, `--objdump` and an
`--evidence-directory` to `tests/consumer/audit.py` to repeat the checks on
standalone or sanitizer builds. Disassembly and attributed call records remain
in that evidence directory; sanitizer instrumentation does not bypass the audit.
This is bounded functional evidence, not the independent process egress gate.

## Scope of application coverage

Linking does not redirect an existing dependency's sockets. Inventory every
network dependency and remove, disable or adapt autonomous DNS, proxy discovery,
certificate fetching, telemetry, updaters, crash reporting, QUIC, WebRTC,
plugins and subprocesses. Proxy variables are ignored by these examples. An
unadaptable dependency prevents an application-wide coverage claim.

TLS is required for application confidentiality beyond the peer. Keep TLS
libraries outside the core archive and feed them only via memory/callback I/O
over `wgc_read`/`wgc_write`, preserving hostname/SNI and local trust verification.
TLS qualification and the independent leak tests remain required before a host
application can claim full coverage. The noisetun review, pinned lwIP TCP
advisory and other release blocks in `dependencies.md` remain in force; these
examples do not clear them or claim production readiness. Linux x86_64 remains
the only client target; follow `porting.md` for any future target qualification.

## Optional TLS over the same streams

Set `-DWGC_BUILD_TLS_EXAMPLE=ON` to build `portable-tls`. This opt-in requires
OpenSSL 3.x development files. OpenSSL links only into that executable and the
test-only negative control; it is absent from `libwireguard-client.a` and is
not required when the option is OFF. The core's static dependency pins and
release gates are unchanged. Qualify and update the optional TLS dependency
according to the embedding application's maintenance policy; no OpenSSL
vulnerability assessment or production release qualification is implied here.

`portable-tls --trust /absolute/local-root.pem` uses the same fixed local lab
profile and three-field private input pipe as the echo clients. Optional
arguments are `--host lab.example`, `--port 7009`, `--path /ok`,
`--io-chunk 1..4096`, and `--timeout-ms 1..30000`. Hostnames are bounded ASCII
names; this demonstration supports IPv4 and IPv6 inner destinations and a deliberately narrow HTTP/1.1
subset with Content-Length, connection-close framing and bounded headers/body.
`--family 4|6` selects the inner dial/resolver family explicitly and preserves
that choice through HTTPS redirects. Family 6 uses the IPv6 lab profile above;
the logical hostname, SNI, certificate checks and numeric outer peer do not
change. IPv6 service addressing through DNS does not add IPv6 URL-authority
syntax support.
HTTP Host includes the port for nondefault HTTPS authorities; TLS SNI and
certificate verification continue to use the unchanged hostname alone.
It does not support IPv6 URL authorities, IDNA conversion, userinfo, query
strings, chunked HTTP, HTTP/2 or arbitrary URL schemes. Unsupported input fails.
Response field names are recognized case-insensitively. Exactly one numeric
Content-Length is required; duplicate Content-Length, any Transfer-Encoding,
duplicate Location, folded fields and control bytes are rejected. Even equal
duplicate lengths or locations are outside the supported framing contract.

TLS uses two memory BIOs, never a socket BIO, file descriptor, connect helper or
TLS-owned resolver. Ciphertext is drained through `wgc_write`, retrying only
its unaccepted suffix, and fed from partial `wgc_read` results. WANT_READ and
WANT_WRITE keep the original plaintext write arguments until OpenSSL accepts
them. One monotonic budget covers DNS, dial, handshake, request, response and
every redirect. Incoming certificate chains, HTTP data and redirect count are
bounded. The client requires TLS 1.2 or newer and an authenticated close_notify;
truncation, cancellation and timeout are errors with no alternate transport.

The immutable original name retained by `wgc_stream_server_name` supplies SNI
and `SSL_set1_host`; numeric redirect targets use IP certificate verification.
Chain and hostname verification are mandatory, with no permissive callback.
No application request is written before verification succeeds. The explicit
local PEM trust file is the only trust input: there is no system-store fallback,
AIA/OCSP/CRL fetcher, default verify path or certificate download. OpenSSL config
autoload is disabled, so proxy/trust/config environment variables do not choose
an independent path. This example has no session cache shared across requests.
Provision and refresh local trust/revocation inputs offline in the embedding
application; an unavailable revocation service never justifies a direct fetch.

The client parses a real authenticated HTTP 302 Location and permits only
bounded HTTPS redirects. Each hop creates a new stream through `Network` and
performs a fresh TLS identity check. The local `/redirect` service directs it to
excluded `203.0.113.8`; the new dial returns denied before another TLS session or
request can start. There is no downgrade to plaintext or retry through a host
socket. Output reports numeric errors, fixed stages, verified-session count and
I/O counts, without credentials or response payloads. A successful verified
handshake can still be followed by failed I/O; only result zero is success.

The test peer's optional `-tls-directory` flag creates disposable public roots
and valid/expired leaf certificates, with signing keys kept only in the peer's
memory. It serves TLS on inner `198.18.0.9:7009` and an expired certificate on
port 7012, entirely inside its userspace WireGuard stack. The `application`
label, with both TLS and the explicitly rebuilt interop lab enabled, checks
valid local trust, mismatched hostname, expired certificate, unrelated trust
anchor, real denied redirect, abrupt stream loss, timeout and hostile proxy/
trust environment settings. Seventeen-byte client transfers and thirteen-byte
peer ciphertext writes exercise partial TLS I/O. A separate single-byte lane
also splits the client close_notify across many writes. The peer sends its
alert with CloseWrite and waits for client close before tearing down TCP, so
the success fixture cannot reset the client's remaining alert bytes.
Peer receipts independently
record SNI, completed handshakes and application requests; rejected identities
must produce no request. Route/resolver snapshots stay unchanged. These are
functional checks; independent process egress qualification remains required.
The harness also loads a test-only resolver observer into the client process,
including its shared TLS dependencies. Its numeric-only negative control must
record one intercepted call; every TLS case must record zero calls to
getaddrinfo/gethostbyname/gethostbyname2/getnameinfo. This observer is excluded
from example and archive linkage and is unavailable in testing-OFF builds. It
does not observe arbitrary raw syscalls or replace the independent egress gate.
The peer owns and joins accepted TLS connections before exit, retaining failure
receipts even when a client rejects a certificate and aborts immediately.
The TLS lanes also observe Host at both ports of an allowed redirect, repeat
certificate verification for a mismatched redirected hostname, and reject
mixed-case conflicting/identical lengths, Transfer-Encoding and duplicate
Location fields. Audit reports use content-addressed filenames covering the
audit script, source, object and executable identities, preserving earlier runs.

The source/object/final-executable audit includes the TLS executable when
enabled. It rejects socket BIO constructors, descriptor attachment, default
trust paths, certificate-verification replacement and HTTP fetch helpers, and
must reject a linked `BIO_new_connect` negative control that is never executed.
Use `--tls` and `--tls-negative` alongside the existing audit arguments for a
standalone or sanitizer build. Only the Linux UDP adapter may make the final
executable's socket/bind/connect/send/recvmsg calls.

| Independent path in a host application | This example / required integration action |
| --- | --- |
| DNS, proxy discovery and proxy environment | Public tunnel resolver only; no proxy discovery API or environment lookup |
| TLS certificate fetching, system trust discovery and plugins/providers from config | Explicit local trust; config autoload disabled; no network BIO or fetch helper |
| Telemetry, updaters and crash reporting | No such modules linked; remove, disable or adapt them in the host |
| QUIC and WebRTC | Not implemented or linked; disable them or provide a separately qualified tunnel adapter |
| HTTP redirect, reconnect and retry | Only fresh public-API streams; bounded HTTPS redirects; errors stop |
| Dynamic application plugins and subprocesses | No loading or launch API; unadaptable modules prohibit a coverage claim |

OpenSSL is a general-purpose dependency containing unused networking helpers;
linking it does not confine arbitrary application code. The observed guarantee
comes from the restricted call sites and configuration exercised here. Preserve
these restrictions and run the host application's egress tests before claiming
application-wide coverage.

The C++ example also has an opt-in `--transition` qualification mode for the
offline egress lab. Its bounded phase-control input and guest-only fault flags
are described in [verification.md](verification.md). Normal invocation retains
its existing provisioning format and behavior. Every transition uses the same
public transport API; this adds no direct networking path.
