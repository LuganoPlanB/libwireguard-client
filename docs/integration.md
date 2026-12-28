# Move an app's network calls into the tunnel

Start at the point where your app resolves a name or opens a connection.
Linking the SDK leaves ordinary sockets untouched. Route each operation
through one adapter, including retries, redirects and background tasks.

In `examples/portable-client`, the C++ client calls `portable_client::Network`.
The C17 client in `c17.c` calls the public API directly.

| Existing application entry point | Protected application replacement |
| --- | --- |
| `getaddrinfo` | `wgc_resolve` for counted A/AAAA answers, or `wgc_dial_hostname` for a named TCP request |
| `connect` | `Network::connect` → `wgc_dial_hostname`, or `wgc_dial` for an explicit numeric endpoint |
| `send` | `wgc_write`; retry only the accepted prefix's remainder |
| `recv` | `wgc_read`; distinguish EOF, cancellation and timeout |
| `sendto` | `wgc_udp_open` with an immutable destination, then `wgc_udp_send` |
| `recvfrom` | `wgc_udp_recv`; complete message and checked remote tuple only |
| `shutdown` | `wgc_shutdown_write` for ordered TCP FIN; flow/tunnel cancel for abort |
| `close` | Cancel outstanding tasks, join them, release flows, then close and release the tunnel. |

## Request lifetime

Start the tunnel with `Network::start` before scheduling work. Give each
request one monotonic deadline. The C++ example spends that budget on DNS,
dialing, partial writes, half-close and partial reads. It expects exactly
as many TCP bytes back as it sent, or one complete UDP reply.

Retry only the unwritten suffix. Check every new destination, even after
a successful lookup. `--redirect NAME` simulates a second request after
the first echo. Try `203.0.113.8` to see the route check refuse it before UDP
starts. The TLS example below parses actual HTTP redirects.

The C++ wrappers own their handles and clean up on early returns. In a
multithreaded app, cancel and join tasks before releasing their handles.
Call `stop` to cancel the tunnel, close it and report cleanup errors.
See [handle ownership](api.md#opening-monitoring-and-closing).

## Build the examples

Install the [SDK](sdk.md) with `cmake --install BUILD --prefix /absolute/SDK`.
From the repository root, build the examples against that installation.

```sh
cmake -S examples/portable-client -B /absolute/scratch/client -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DCMAKE_PREFIX_PATH=/absolute/SDK
cmake --build /absolute/scratch/client --verbose
```

### Run against the local peer

The examples connect only to `127.0.0.1:PORT` with MTU 1420. Your app
must supply its own [configuration](api.md#validation-and-owned-configuration)
for a remote peer. Never feed real VPN profiles to these examples.

Start the [local lab](peer.md). Use its `generate` and `server` commands to
get disposable credentials and the port from the readiness file. Pipe three
whitespace-separated tokens to `portable-client` or `portable-c17`, then
close stdin. Keep keys off the command line.

1. Client private key, 64 hex characters.
2. Peer public key, 64 hex characters.
3. Loopback UDP port, one to five decimal digits in the valid port range.

Extra or malformed input fails without echoing it. Expect `result=0` on
success. Failures exit nonzero. The C17 client uses IPv4 and per-call
timeouts. The C++ client accepts these options.

| Option | Effect |
| --- | --- |
| `--family 4` (default) | Use `10.77.0.2`, resolver `10.77.0.1:53` and routes `10.77.0.0/24` and `198.18.0.0/24`. |
| `--family 6` | Use `fd77::2`, resolver `[fd77::1]:53` and route `fd77::/64`. The outer socket stays IPv4. |
| `--name NAME` | Change the TCP target. In IPv4 mode, `lab.example.` resolves to `198.18.0.9`. Both echo services use port 7007. |
| `--no-resolver` | Disable inner DNS. |
| `--timeout-ms 1..30000` | Set the request budget. |
| `--redirect NAME` | Try a second, nonempty target. |
| `--request-id HEX32` | Replace the first 32 echo bytes with 32 lowercase hex characters for comparison with the peer receipt. |

## Check the app

Run the `application` CTest label with `WGC_INTEROP_LAB_BINARY` set as in
[the peer guide](peer.md). Tests cover both clients, move and early-return
cleanup, invalid input, a missing resolver, a silent peer, denied redirects
and proxy environment settings. The peer checks TCP and UDP lengths and
hashes. The harness checks logs for credentials and deletes test keys.

`tests/consumer/audit.py` checks source, object imports and disassembled
call sites. Only the Linux UDP adapter may open a socket, bind, connect,
send or call recvmsg. A linked direct socket/process control must fail the
audit without running. Use `--help` for standalone and sanitizer build inputs.

Inventory every dependency in your own process. If you cannot disable or
adapt an independent network path, limit your coverage claim accordingly.
Run [egress tests](verification.md) on the app itself.

## Optional TLS over the same streams

Build `portable-tls` with `-DWGC_BUILD_TLS_EXAMPLE=ON` and OpenSSL 3.x
development files. Only the example and its test control link OpenSSL.
Your app owns TLS updates, local trust and certificate verification.
WireGuard protects the path to the peer. Use TLS to protect the connection
all the way to the service.

`portable-tls --trust /absolute/local-root.pem` uses the same fixed local lab
profile and three-field private input pipe as the echo clients. Optional
arguments are `--host lab.example`, `--port 7009`, `--path /ok`,
`--io-chunk 1..4096`, and `--timeout-ms 1..30000`. Use ASCII names and select `--family 4|6`. Redirects keep
the same inner family and outer peer. HTTP Host includes a nondefault port.
SNI and certificate matching use the hostname alone.

The example accepts a small HTTP/1.1 subset. It requires one numeric
Content-Length and connection-close framing. It bounds headers and body,
compares field names case-insensitively and rejects duplicate lengths or
locations, folded fields, control bytes and Transfer-Encoding. IPv6 URL
authorities, IDNA conversion, userinfo, query strings, chunking, HTTP/2
and non-HTTPS redirects are outside its scope.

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
socket. Only a zero result means the request succeeded. Logs omit credentials
and response bodies.

### TLS tests

The test peer creates disposable roots and valid and expired certificates
with `-tls-directory`. Signing keys stay in memory. It serves TLS on inner
`198.18.0.9:7009` and the expired certificate on port 7012.

The `application` tests check trust, SNI, hostname mismatch, expiry, an
unrelated root, redirects, framing errors, connection loss, timeouts and
hostile proxy and trust settings. The peer records handshakes and requests.
Rejected identities must produce no request. Small transfers, including
single-byte writes, exercise partial I/O through the closing TLS alert.

A test-only observer intercepts host resolver calls. Its control must record
one call and the TLS cases must record none. This cannot detect arbitrary
raw syscalls. The executable audit also rejects socket BIOs, descriptor
attachment, default trust paths, replacement verification and HTTP fetch
helpers. Use `--tls` and `--tls-negative` to include the linked
`BIO_new_connect` control. Never run that control.

## Check for paths around the tunnel

| Network path | What to check |
| --- | --- |
| DNS and proxies | Use the tunnel resolver. Disable automatic proxy discovery. |
| TLS certificate fetching, system trust discovery and plugins/providers from config | Explicit local trust; config autoload disabled; no network BIO or fetch helper |
| Telemetry, updaters and crash reporting | No such modules linked; remove, disable or adapt them in the host |
| QUIC and WebRTC | Not implemented or linked; disable them or provide a separately qualified tunnel adapter |
| HTTP redirect, reconnect and retry | Only fresh public-API streams; bounded HTTPS redirects; errors stop |
| Dynamic application plugins and subprocesses | No loading or launch API; unadaptable modules prohibit a coverage claim |

OpenSSL includes networking helpers the example never calls. Check your
own call sites and configuration. See [verification](verification.md) for
the C++ client's optional `--transition` mode and offline fault tests.
