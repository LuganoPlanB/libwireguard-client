# Test the client against an independent peer

Use the local lab for reproducible TCP, UDP and DNS checks. The Go peer and
client use separate WireGuard implementations. For an internet check, see
[the Proton test](#live-proton-https-acceptance). A remote echo server is
optional.

## Controlled peer fixture

1. Give the client an exclusive /32 or /128 and register its disposable
   public key with the server. Supply the server public key and numeric UDP
   endpoint to the client. Never use host DNS to find the peer.
2. On the server, allow the assigned client addresses. On the client, allow
   the inner services and resolver. The outer endpoint is separate.
3. Check TCP echo on the peer and beyond its subnet, plus UDP DNS. A routed
   service needs forwarding, firewall permission and a return route. Use NAT
   only if the approved topology requires it. Get permission before changing
   any infrastructure.
4. Record the implementation, endpoint, addresses, ports, routes, prefixes
   and expected DNS records. Verify them with the reference client first.
   Repeat after any change. If the reference fails, check the lab before
   diagnosing the library.

## Local standalone reference lab

The test module in `tests/interop` pins wireguard-go
`v0.0.0-20250521234502-f333402bd9cb` at
`f333402bd9cbe0f3eeb02507bd14e23d7d639280`. It uses gVisor netstack
and shares no engine or IP stack with the library. Use Go 1.23.1 or later
(tested with 1.24.4). Only the lab needs Go.

The server and reference client run separately with their own keys and UDP
sockets. The driver starts and stops both. By default they advertise IPv4
loopback and contact only loopback, but the upstream bind listens on wildcard
IPv4 and IPv6 addresses. Use an isolated host if necessary.

| Item | Lab value |
| --- | --- |
| Client inner address / server AllowedIPs | `10.77.0.2/32` |
| Peer service | `10.77.0.1:7007`, TCP echo |
| DNS service | `10.77.0.1:53`, UDP, `lab.example. A 198.18.0.9` |
| Routed service | `198.18.0.9:7007`, TCP echo on a distinct inner stack |
| Reference client AllowedIPs | `10.77.0.1/32`, `198.18.0.0/24` |
| Outer endpoint | Fresh `127.0.0.1:<ephemeral port>` in protected readiness file |

The test-only IPv4 router sends peer-service packets to the directly attached
stack and packets for `198.18.0.9` to the separate routed-service stack. It
decrements TTL and recomputes the IPv4 header checksum on forwarded packets in
both directions. The service stack's default route returns client replies
through the router and WireGuard. Unknown destinations and expired TTLs are
dropped. No NAT or host forwarding is involved. Successful off-subnet echo plus
the server's positive forwarded-packet count demonstrates this userspace lab
route; it does not qualify any external server's kernel forwarding or NAT.

Build only in owned scratch outside the source tree, with no toolchain install:

```sh
# Set these to absolute paths. SCRATCH must already exist outside the repository.
SOURCE=/absolute/path/to/libwireguard-client
SCRATCH=/absolute/owned/scratch
mkdir -p "$SCRATCH/lab-source"
cp "$SOURCE/tests/interop/"*.go "$SOURCE/tests/interop/go.mod" \
  "$SOURCE/tests/interop/go.sum" "$SCRATCH/lab-source/"
export GOPATH="$SCRATCH/gopath" GOMODCACHE="$SCRATCH/gomod" GOCACHE="$SCRATCH/gocache"
export GOTOOLCHAIN=local
cd "$SCRATCH/lab-source"
go mod download
go mod verify
go test -mod=readonly ./...
go build -mod=readonly -o "$SCRATCH/interop-lab" .
python3 "$SOURCE/tests/interop/readiness.py" \
  --binary "$SCRATCH/interop-lab" --work-directory "$SCRATCH"
```

Keep the pinned modules and `go.sum` in the verified cache for offline runs.
The driver refuses root, effective capabilities and scratch inside the repo.
It creates a 0700 directory and 0600 inputs, generates fresh keys and passes
only file paths on the command line. It rejects symlinks, FIFOs, foreign
owners, group or world permissions and files over 4,096 bytes. It closes
inherited descriptors, removes proxy settings and reaps its processes.
It scans logs for keys and removes credentials on exit. Never log profiles,
environment dumps, UAPI state or payloads.

Expect a handshake, positive counters, 4,096 echoed bytes per service,
a matching DNS A record and actual forwarding. The driver also tests bad
credentials and readiness files, port mismatches and endpoint permissions.
Check the JSON report for failures, skips, elapsed time and changes to host
routes or DNS. Use [guest tests](verification.md) for syscall observation.

For separate manual endpoints, create a fresh mode-0700 directory outside the
source tree, run `interop-lab -mode generate -directory DIRECTORY`, then run
`interop-lab -mode server -input DIRECTORY/server.json -ready DIRECTORY/ready.json`
in one terminal. In another terminal run
`interop-lab -mode probe -input DIRECTORY/client.json -ready DIRECTORY/ready.json`.
The readiness file contains public service/endpoint metadata only, but is also
mode 0600. Stop the server with SIGTERM or Ctrl-C, wait for its exit, then delete
the private directory. Never reuse a previous readiness file or credentials;
creation uses exclusive files so a stale run fails instead of overwriting them.

To register readiness and the isolated consumer with CTest, configure the ordinary Debug or Release
build with `-DWGC_INTEROP_LAB_BINARY=/absolute/scratch/interop-lab` alongside
the normal locked archive input. Then run:

```sh
ctest --test-dir /absolute/scratch/build --output-on-failure --no-tests=error -L interop
```

Without the lab binary, CMake omits these tests. Keep `--no-tests=error`.
Check `go version -m` against `go.mod` and `go.sum` or rebuild the peer.
A testing-disabled SDK build needs neither Go nor Python for the lab.

## Standalone public-API echo consumer

`examples/echo` links the public header and static archive with the system
C++ runtime and threads. It uses numeric addresses and one outer UDP socket.
It never launches the peer. See [SDK installation](sdk.md) for packaging.

```sh
mkdir -p "$SCRATCH/sdk/include" "$SCRATCH/sdk/lib"
cp "$SOURCE/include/wireguard_client.h" "$SCRATCH/sdk/include/"
cp /absolute/current/build/libwireguard-client.a "$SCRATCH/sdk/lib/"
cmake -S "$SOURCE/examples/echo" -B "$SCRATCH/echo-build" -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DWGC_SDK_ROOT="$SCRATCH/sdk"
cmake --build "$SCRATCH/echo-build" --verbose
"$SCRATCH/echo-build/wgc-echo" --config /protected/client.conf \
  --payload /protected/request.bin --timeout-ms 3000
```

The operator supplies configuration and a nonempty payload through regular,
non-symlink files owned by the current UID with no group/world permissions.
Keep their parent directory mode 0700 and both files outside the source tree.
Configuration is bounded to 8192 bytes and payload to 65536 bytes. Neither keys
nor payload bytes belong on command arguments or in logs. The consumer wipes
its temporary input and key storage, copies configuration through `wgc_open`,
and releases streams/tunnel with RAII on success and failure. It refuses root.
The driver also requires zero effective capabilities.

The configuration is strict newline-delimited text and rejects embedded NUL
bytes before parsing any field. Protected file opens use `O_NONBLOCK` before
regular-file validation, including for the payload. The following fields occur
exactly once except `allowed_prefix`, which may repeat up to 256 times. A final
newline is required. Values below are explanatory placeholders, not a profile:

```text
WGC_ECHO_V1
private_key=64_HEXADECIMAL_DIGITS
peer_key=64_HEXADECIMAL_DIGITS
preshared_key=-
outer_address=NUMERIC_IPV4_OR_IPV6
outer_port=UDP_PORT
local_address=ASSIGNED_CLIENT_IPV4
service_address=INNER_ECHO_IPV4
service_port=TCP_PORT
mtu=1420
allowed_prefix=PERMITTED_IPV4/CIDR
```

Use a 64-digit nonzero hexadecimal key for `preshared_key` when provisioned, or
`-` to omit it. This example file parser accepts only numeric IPv4 inner
destinations; the library itself supports numeric IPv4/IPv6 TCP and UDP.
Hostnames are not accepted. Prefix and destination admission still comes from the library; this
file parser cannot authorize host fallback. `--timeout-ms` accepts 1–30000 and
uses one monotonic budget across dial/write/read. Partial writes and reads are
handled until the payload is echoed and compared byte-for-byte. The result
contains only stage/error, byte counts, authentication history, sanitized
WireGuard TX/RX counters and elapsed milliseconds. Exit 0 means matching bytes
and an authenticated handshake; exit 2 means `WGC_TIMEOUT`; other errors exit 1.
`--observe-ms` (0–1000, default 0) adds an optional post-open observation window
before that operation budget. It is used by the local test harness,
and does not change library behavior or add an application callback.

## Test the standalone client

The `interop-isolated-consumer` test builds the standalone example in fresh
scratch with only the public SDK. It inspects ELF imports and runs the
reference probe first. The client uses `WG_INLINE_CRYPTO=1`.

- With valid keys, send a different 4,096-byte payload to each echo service.
  Require matching bytes, authentication, positive counters and exactly one
  server receipt per SHA-256 digest.
- Repeat with an unregistered key, then with the server stopped. All four
  attempts must time out within the 1,200 ms operation budget plus bounded
  cleanup. Require zero app bytes, no authentication and no matching receipt.
- Supply FIFO configuration, a FIFO payload and an embedded NUL in the outer
  address. Each must fail before open within two seconds, with only an input
  error. Close inherited descriptors, remove proxy settings and delete keys
  and payloads on every exit.

When testing an instrumented archive, pass matching sanitizer compile/link
flags to the fresh standalone example through `CXXFLAGS` and `LDFLAGS`.
Clang ASan's driver also links system `libresolv.so.2` for runtime interceptors.
The harness permits that additional import only when its generated compiler
identity is Clang and its actual compile command enables AddressSanitizer.
Ordinary consumer imports and the portable core's resolver-symbol checks
retain their existing restrictions; this runtime allowance does not enable
host DNS in the library.

The driver samples `/proc` for one UDP socket connected to the expected
loopback peer, zero effective capabilities, no TUN and no child process.
Host routes and DNS must stay unchanged. CTest prints the path and hash of
the JSON report, including the six flow cases, three input controls,
commands, imports, snapshots and receipts. Sampling can miss short events.

## Optional external lab endpoints

Use these flags only on infrastructure you have permission to test.
They select endpoints. They do not provision hosts, open firewalls, transfer
credentials or guarantee reachability.

Build the pinned lab binary for the authorized peer host and verify its module
identity with `go version -m`; retain its executable digest and the process
identity as administrator evidence. Generate fresh synthetic credentials in a
mode-0700 directory as above. Through an already authorized secure channel,
place only `server.json` on the peer host and only `client.json` on the client
host, with mode 0600 and each destination operator as owner. Do not copy real
profiles, log keys or pass key bytes on command arguments.

On the peer host, select an already permitted numeric unicast address and UDP
port and explicitly advertise it:

```sh
umask 077
interop-lab -mode server -input /protected/server.json \
  -ready /protected/ready.json \
  -advertise-endpoint NUMERIC_PEER_IP:51820 > /protected/receipts.log
```

For numeric IPv6 use bracket syntax, for example `[NUMERIC_IPV6]:51820`.
`-advertise-endpoint` is the server's explicit non-loopback opt-in. It chooses
that fixed listen port; optional `-listen-port` must be the same port. Without
an advertisement, the default is loopback and an ephemeral port (or an explicit
`-listen-port`). A port mismatch fails before credentials or sockets are
acquired. Hostnames, zero ports, unspecified, multicast, scope-dependent and
IPv4-mapped addresses are rejected. The standard bind listens on its ordinary
wildcard interfaces; the advertised address may be an administrator-managed
same-port NAT address. Different external/internal port mapping is not modeled.
The operator must verify reachability and existing firewall/NAT state separately.

The server uses the same fixed inner /32, memory-only routed-service stack,
TCP echo and UDP DNS services from the table above. This setup needs no kernel
TUN or host forwarding change. Existing server infrastructure can instead be
used if its administrator provides the corresponding addresses, routes,
services and independently identified implementation; this lab's readiness
probe intentionally expects the fixed service map and pinned Go implementation.

Copy the mode-0600 public readiness record to the client host through the
authorized channel. On that host, match the exact numeric address and port
explicitly when running reference readiness:

```sh
interop-lab -mode probe -input /protected/client.json \
  -ready /protected/ready.json -allow-endpoint NUMERIC_PEER_IP:51820
```

The probe refuses non-loopback readiness by default. `-allow-endpoint` must
match the ready record's numeric address and port, including when loopback is
used. A missing or mismatched permission fails before creating the WireGuard
device or UDP bind. `-allow-endpoint` is probe-only; advertisement/listen options
are server-only. Readiness must pass both echoes, DNS, authentication and
positive counters before the static consumer is evaluated. Run the reference
probe to completion and exit it; only the static consumer is needed locally
for the subsequent exchange.

Provision the standalone consumer's protected text configuration with this
endpoint, the generated client/server keys, assigned `10.77.0.2`, and both
allowed service prefixes. Generate a fresh protected 4096-byte payload per
service. Retain its SHA-256 digest and compare it with exactly one
`RECEIPT service=... bytes=4096 sha256=...` line from the independently running
server. Receipt is recorded as soon as the server has read those 4096 bytes,
independently of TCP close delivery. Require the consumer's matching-byte,
authentication and positive-counter result as well. Keep raw payloads out of
logs and remove the private files after their last authorized consumer.

Repeat both services with a valid but unregistered private key in a separate
protected configuration, retaining the actual server public key. These must
time out unauthenticated with zero app bytes and no matching server receipt.
Then the peer operator stops only the owned server process with SIGTERM and
waits for its exit; repeat both services offline with the valid configuration.
Use the same finite operation budget and collect absence of delivery. Capture
the client's pre/post route/DNS fingerprints, ELF imports and live process
observations without changing host settings.
Keep the client and server results together with the binary identities
and test times. A local metadata check cannot prove remote delivery.

## Live Proton HTTPS acceptance

Use an authorized profile outside the source tree. Read it through protected
input. Never put keys in arguments, environment variables or logs.

1. Run the independent Go client through Proton. Resolve `ip.me` inside the
   tunnel, verify the certificate and keep the returned IPv4 for comparison.
   Stop the reference process before starting the library client.
2. Link a separate HTTPS client to the static SDK. Use the tunnel resolver
   and `wgc_dial_hostname`, then drive OpenSSL through memory BIOs. Verify
   the chain and hostname. The tracked echo example does not speak HTTPS.
3. Require HTTP 200, the same public IPv4, authentication and positive
   counters. Record binary hashes, timing and the comparison result. Check
   for one outer UDP socket, no TUN, children or capabilities, and unchanged
   host routes and DNS. No provider logs or server administration are needed.

On 2026-12-27 the first monitored attempt at 12:04:12 UTC authenticated but
failed to complete TLS/HTTP. The cause remains unknown. Runs at 12:04:48
and 12:05:16 UTC both succeeded using a numeric service address from the
reference. A later [Release check](release-audit.md) also tested hostname
dialing. These results cover the observed requests only.

## UDP, TLS and dual-stack fixtures

The IPv4 tests in `tests/udp` use direct
and routed UDP echo on port 7007 and wrong-source injection from port 7008.
They send no DNS queries. The 24 checks across three MTUs require 27 exact peer
message receipts and 27 successful wrong-source transmissions; raw messages
and keys are never logged. Additional UDP-first tests use a fresh peer per MTU.
The test-only UDP control service on port 7010 supplies deterministic loss,
duplicates, reordering, bursts and delayed replies. Pressure/teardown tests
keep a TCP echo progressing, observe blocked cancellation, reuse PCB addresses
and reopen with fresh keys and a different outer peer while reusing an inner
port. See `api.md` for the unavoidable freshness limit if an application instead
reuses the same peer identity and exact tuple. Leakage,
other operating systems and future mobile qualification still require the
native checks documented in `porting.md`.

The TLS fixture additionally listens at inner `fd77::1` on the same TLS ports,
and the inner DNS service listens at both `10.77.0.1:53` and `[fd77::1]:53`.
The synthetic `egress-ID.good.dns.example.test` namespace returns the matching
service family. Disposable fixture certificates include the wildcard for that
test namespace; normal `lab.example` behavior and negative identity cases stay
unchanged. Egress-specific DNS and authenticated HTTP request receipts contain
name/request SHA-256 values, family and service metadata, never keys or payloads.
These additions are test infrastructure, not a production certificate policy.

The independent local peer also provides static `fd77::1` TCP/UDP echo with
client `fd77::2/128`. The `tests/ip` suite uses numeric loopback endpoints on
both outer families and checks the four inner/outer combinations plus IPv6-only
client configurations. It sends no DNS queries and changes no host interface,
route or resolver. The same pinned independent implementation supplies exact
payload receipt digests and wrong-sender injection evidence. Its IPv6 service
is directly attached to the in-memory stack; the routed IPv4 fixture retains
its separate routing checks. Security release gates remain unchanged.

`tests/ip/mtu_path.py` puts a transparent loopback UDP size limiter
between that real peer and the client. It counts encrypted frames, models
outer IP/UDP header sizes, and silently drops frames above a provisioned
budget. It does not change host routes, MTUs or firewall rules and never opens
an ICMP socket. Fitting-path cases verify a 64 KiB TCP receipt digest and
empty/boundary UDP receipts. Five blackhole cases deliberately withhold ICMP
and require bounded API timeouts and close settlement. See `api.md` for the
padding-aware provisioning rule; these controlled paths do not discover or
qualify a remote deployment's PMTU.

## Controlled library DNS transport

The opt-in `resolver-inner-transport` test uses this same pinned independent
WireGuard Go peer and gVisor inner UDP service. Rebuild the fixture with the
current `tests/interop` sources, including `dns_lab.go`. Each run uses fresh
keys and unique synthetic names; server logs retain only case labels and query
counts. The resolver returns controlled A/AAAA and CNAME answers or malformed,
wrong-question/transaction, NXDOMAIN, TC, cyclic and silent responses. A second
inner UDP source port sends a deliberately different answer before the correct
source reply. Exact returned bytes prove that the configured source won.
Consecutive normal calls have no consumer retry. Controlled owner-initialization
and slot holds check the original deadline, and 32 actual UDP contexts exercise
resource exhaustion. Internal mutex retries publish no query; the twelve exact
peer receipts detect duplicate DNS requests.

The resolver counts every received packet before parsing/classification. The
driver requires twelve total packets as well as twelve classified queries, and
the client counts actual inner UDP sends across numeric/missing-resolver calls.
Full returned address octets must match the independent fixture. These checks
verify no numeric or
missing-resolver query, and checks unchanged host route/resolver fingerprints.
Client linker wrappers require exactly the two provisioned outer UDP lifetimes
and zero host resolver calls. Both peer and consumer settle and synthetic
credentials are removed on failure too. This is local functional transport
coverage; independent egress and security qualification keep
their separate gates. The upstream lwIP DNS app remains disabled.

`resolver-candidate-policy` adds mixed A/AAAA answers with denied addresses,
all-denied and short-output results, real hostname echoes in both families,
and a real refusal followed by an allowed routed echo. The peer owns an extra
inner address `10.77.0.4` with no echo listener, so its TCP stack returns the
first candidate's reset. `10.77.0.5` is deliberately silent. A 200ms DNS delay
then refusal/silent candidates exercises a 300ms shared budget; client linker
observations require identical lookup/attempt deadlines and no third SYN.

The peer returns a denied address on the second rebinding query. After close,
the client reopens with resolver `10.77.0.1:55`, whose changed answer must be
used for that same name. The old tunnel/stream cannot reach it, while the old
stream's copied TLS identity remains readable. IPv4-only reopen denies IPv6
before querying. All main/alternate resolver packets, classified query counts,
six independent 4096-byte echo digests (including CNAME/original-identity), actual refused SYNs, inner packet
destinations and outer socket/host-resolver observations must agree. These
are memory-only lab routes and listeners, with no host configuration changes.

The test-only `-egress-receipts` server option records successful outer UDP sends
as hashes, sizes, tuples and timestamps after the standard bind returns success.
It emits a final count after draining in-flight send receipts at shutdown.
The egress lab correlates each receipt with independent packet capture; default
server and probe behavior are unchanged.
