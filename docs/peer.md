# WireGuard peer and standalone Linux qualification

L12 live acceptance uses the authorized Proton VPN profile for a
certificate-verified HTTPS request to `ip.me` through a standalone public C API
consumer linked to the static archive. Its HTTP 200 result must contain the
same public exit IPv4 as an independent reference client run separately through
Proton. Host route and DNS settings must remain unchanged. The controlled local
peer/routed echo, wrong-key and offline regressions remain required. A
separately managed remote echo server is optional; Proton server logs or
administrative control over its infrastructure are not required.

Only the authorized operator handles the real profile and its protected input
outside the source tree. No profile lookup or peer setup belongs in the
library. Keep keys off command arguments and logs, and retain numeric bootstrap
data without using host DNS. The live acceptance procedure and retained
qualification caveat are described below.

## Controlled peer fixture

For the controlled echo fixture, register an ephemeral client public key with
an independently implemented WireGuard peer, assign an exclusive IPv4 /32
and/or IPv6 /128, and provide the client with the server
public key and a numeric UDP endpoint. Bootstrap must not use host DNS. No
server setup belongs in the library. Obtain infrastructure authorization before
changing any remote interface, firewall, forwarding setting, route or NAT rule.

The server's peer AllowedIPs must contain each assigned client source /32 or /128, so
authenticated client packets have both a valid key and a permitted source.
The client's AllowedIPs must cover every inner service and resolver address;
the endpoint itself is an outer numeric address, not an inner service. Explicit
full coverage for an enabled family is `0.0.0.0/0` or `::/0`. Excluded or omitted
families never permit host fallback. Do not copy lab keys into a deployment.

The administrator must make TCP echo and UDP DNS services reachable inside the
tunnel, including an echo service outside the tunnel-address subnet. Enable
forwarding on each router that needs it, permit the relevant service traffic,
and provide a return route to the client's /32 or /128. Apply NAT only when the
authorized topology requires it; an echo bound to the peer's own address alone
does not prove forwarding. Record the implementation/version, endpoint,
assigned client address, service addresses/ports, permitted prefixes, return
routes, expected DNS records and a readiness observation from an independent
reference client before testing the library. Refresh readiness when any of
these facts change. A readiness failure is a server/environment prerequisite;
a subsequent library failure against the same ready fixture is a client
investigation. Neither result alone establishes the cause of a remote outage.

## Local standalone reference lab

`tests/interop` is an explicit test-only Go module. It pins the official
WireGuard Go implementation to commit
`f333402bd9cbe0f3eeb02507bd14e23d7d639280`, module version
`v0.0.0-20250521234502-f333402bd9cb`, with transitive module hashes in `go.sum`.
WireGuard protocol, authentication and cryptography are upstream; no noisetun,
lwIP or client archive is linked. gVisor netstack provides the inner stacks.
Go 1.23.1 or later is required; the tested host uses Go 1.24.4. This reference
pin is a reproducibility choice for a synthetic local lab, not a production
dependency suitability or security approval. Normal library builds have no Go
requirement and never download modules.

The lab has separate server and reference-client processes, separate keys and
separate standard WireGuard UDP binds. There is no coordinator, inherited
fixture descriptor, kernel TUN, privileged capability, subprocess in the client
library, host DNS lookup or host route change. No runtime coordinator is needed
by either endpoint. The optional readiness driver starts and stops its own
processes; the standalone binaries do not start each other.
By default, upstream's standard UDP bind listens on wildcard ephemeral
IPv4/IPv6 addresses and the advertised endpoint is numeric IPv4 loopback.
Controlled local lanes contact loopback only. The explicit remote controls
below can select a fixed UDP port and advertise a separately authorized numeric
address. Use an isolated test host if these listening sockets are unacceptable.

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

Downloads use the Go module proxy/checksum database; retain `go.sum`, exact
module identities, toolchain identity and build/test evidence. An offline run
requires these verified modules to be present in the owned cache already. The
driver rejects root, effective capabilities and a work directory inside the
source tree. It creates a mode-0700 directory and mode-0600 synthetic input
files. Readers open with `O_NONBLOCK` before checking regular-file type, so a
FIFO does not wait for a writer before validation. They reject symlinks, files
belonging to another UID, files larger than 4096 bytes and group/world
permissions. It generates fresh keys with OS
randomness and passes only file paths on
command arguments. It closes inherited descriptors, removes proxy variables,
uses finite deadlines, joins/reaps its server and deletes credentials on
success or failure. Do not dump input files, UAPI state, environment or raw
payloads to logs. Diagnostics and output contain no keys; the driver scans both
process logs for every generated key before reporting success.

Readiness requires a matching implementation/service map, 4096 unique echoed
bytes from each service, an exact inner DNS A response, a recorded authenticated
handshake and positive WireGuard TX/RX counters. It also checks rejection of
over-permissive secret files, FIFO credentials/readiness and absent readiness
inputs, explicit advertisement/port agreement, exact endpoint permission and
default/mismatched-permission refusal for non-loopback metadata, actual router
forwarding, credential removal and unchanged SHA-256 fingerprints of
`/proc/net/route`, `/proc/net/ipv6_route` and `/etc/resolv.conf`. The JSON report
contains executed/failed/skipped counts and elapsed time. These file snapshots
detect observed changes; they are not an independent syscall/egress observer.
This reference-probe lane exercises IPv4 and A records. The separate `tests/ip`
lane exercises numeric IPv4/IPv6 TCP and UDP with both outer families.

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

The explicit binary option is necessary for this lane. Its absence means the
lane is unconfigured, never passed or skipped-as-success. `BUILD_TESTING=OFF`
does not inspect or require this option, Python or Go. Before relying on the
prebuilt binary, inspect `go version -m` and match its module versions/checksums
against `go.mod`/`go.sum`, or rebuild it from the pinned source as above.

## Standalone public-API echo consumer

`examples/echo` is a separate Linux x86_64 C++20 CMake project. It needs only
`include/wireguard_client.h`, `lib/libwireguard-client.a` and the documented
system C/C++ runtime and thread linkage. It has no vendor/private include paths,
Go runtime, peer process, coordinator, proxy, TUN interface or child process
dependency. It does not configure a peer, change host networking, resolve a
hostname or open a host TCP connection. The library owns its single numeric
outer UDP socket. The example's Linux file/address parsing stays outside the
portable library. SDK copying here tests the installed-style consumption
boundary; relocatable SDK installation and distribution remain the packaging
milestone's work.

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
The qualification driver additionally requires zero effective capabilities.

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
before that operation budget. It is used by the local qualification harness,
and does not change library behavior or add an application callback.

## Controlled local consumer qualification

`interop-isolated-consumer` copies the public header/archive and the standalone
example into fresh scratch, builds without access to private include paths,
checks ELF `NEEDED` entries, and runs an independent reference readiness probe
before the production consumer. It sends a fresh unique 4096-byte payload to
the peer service and another to the routed service. The independent Go server
hashes the bytes it actually receives with SHA-256 and records only service,
byte count and digest. The driver requires one exact receipt for each matching
payload digest and no receipt for the negative payloads. Raw payloads and keys
are never logged.

The driver repeats both services with an unregistered private key, then stops
and reaps the actual peer process and repeats both services while it is
offline. The four negative calls must return `WGC_TIMEOUT`, unauthenticated,
with zero app bytes, within their 1200ms operation budget plus a bounded
observation/cleanup allowance. The valid cases require full byte equality and
positive handshake/counter status. Fresh credentials and payload files are
removed on every exit. All cases close inherited descriptors and stdin, remove
proxy variables and retain only sanitized logs and receipt digests.
The controlled lane explicitly sets `WG_INLINE_CRYPTO=1`; it does not use this
run to claim qualification of every upstream worker configuration.
Three additional input controls require immediate pre-open rejection of FIFO
configuration, FIFO payload and a configuration with an embedded NUL in its
outer address. These controls have two-second process deadlines and must emit
only an input error, with no tunnel-open event.

When testing an instrumented archive, pass matching sanitizer compile/link
flags to the fresh standalone example through `CXXFLAGS` and `LDFLAGS`.
Clang ASan's driver also links system `libresolv.so.2` for runtime interceptors.
The harness permits that additional import only when its generated compiler
identity is Clang and its actual compile command enables AddressSanitizer.
Ordinary consumer imports and the portable core's resolver-symbol checks
retain their existing restrictions; this runtime allowance does not enable
host DNS in the library.

During each live consumer the driver samples `/proc` descriptor targets, UID,
effective capabilities and every thread's child-process list. It requires one
UDP socket connected to the exact provisioned loopback peer, no TUN descriptor,
zero effective capabilities and no child process. Pre/post route and DNS file
fingerprints must match. These are concrete sampled process/configuration
observations, not a complete syscall trace or the later independent egress
proof. The controlled server is a separate local process: this lane establishes
independent implementation compatibility, but does not establish that only the
app is running on a machine whose peer is separately administered elsewhere.

Each CTest run emits a bounded summary and a path/hash to complete JSON evidence
containing exact build/consumer commands, six flow cases, three input controls, process snapshots,
imports, distinct server receipt correlations, pre/post fingerprints and
cleanup. The consumer executable itself never starts the lab and can be copied
to an authorized host and pointed at a separately running external peer using
the same protected-input interface.

## Optional external lab endpoints

This controlled remote echo procedure is optional for L12. Only an authorized
operator may perform it on separately
administered infrastructure. The flags select endpoints; they do not grant
infrastructure authority, provision a host, open a firewall, configure a route
or assert that a listener is reachable. No automated remote provisioning,
profile lookup, credential transfer or host configuration is provided here.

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
observations without changing host settings. Retain paired client and
administrator evidence with candidate/binary identities and observation times.
Retain these observations when electing to qualify a controlled remote echo
fixture; they are not required for the Proton HTTPS acceptance lane. Successful
local tests do not supply controlled remote observations. The local endpoint
tests exercise explicit loopback advertising and exact
permission, and validate non-loopback acceptance/refusal as metadata without
sending any non-loopback packet.

## Live Proton HTTPS acceptance

The authorized operator first runs the independent WireGuard Go reference
through Proton, resolving the service inside that tunnel and performing a
certificate-verified HTTPS request to `ip.me`. Retain its public exit IPv4 for
comparison, then stop and reap the reference process before starting the
library consumer. Reference resolution supplies numeric service bootstrap;
this does not implement or qualify the library's deferred DNS API.

Run the standalone public C API consumer against the current static archive
with the protected Proton configuration and numeric service address. It must
need no local peer process, inherited fixture descriptors, proxy, TUN or
elevated rights. The live probe uses OpenSSL memory/custom BIO integration over
`wgc_read`/`wgc_write`, verifies the TLS hostname and certificate chain for
`ip.me`, and requires HTTP 200 and an IPv4 matching the reference. OpenSSL is an
application-level TLS dependency of this probe, not part of the WireGuard
client archive. The tracked `examples/echo` consumer remains the controlled
echo regression example; it is not the HTTPS probe.

Retain the archive and consumer identities, authentication and positive TX/RX
counters, verified TLS/HTTP/IPv4 comparison, elapsed time, imports and sampled
process isolation. Compare pre/post route and DNS fingerprints. Together with
the controlled local payload, wrong-key and offline regressions, these satisfy
the revised L12 functional acceptance criteria. No controlled remote echo
receipt, Proton server log or infrastructure change is needed for this lane.
Independent syscall/egress qualification and the full accumulated suite retain
their separate gates.

The root's sanitized observations on 2026-12-27 record two successful live
runs, starting at 12:04:48 UTC and 12:05:16 UTC, using the same current probe
binary and archive. Both authenticated, verified TLS, received HTTP 200 and
matched the independent reference's public IPv4. The root ran the consumer
with an empty environment after the reference exited and observed one UDP
socket, no child process or TUN descriptor, and zero effective capabilities.
Pre/post host route and DNS fingerprints matched. These are retained
observations at their original times, not a continuous availability claim.

An earlier monitored invocation at 12:04:12 UTC authenticated but failed to
complete verified TLS/HTTP. Its cause was not established and the failure was
not reproduced in the two subsequent successful runs. Preserve that failed
observation alongside the successes as a qualification caveat; do not count
it as a pass or claim that its cause was fixed.

The noisetun independent security review and lwIP TCP/DNS advisory gates in
`dependencies.md` remain blocking. A successful synthetic lab cannot resolve
them or establish production readiness. DNS here tests the server/reference
fixture only. The bounded library resolver now has its own controlled lane
described below. The connected IPv4 UDP
ownership lane in `tests/udp` extends this independent local peer with direct
and routed UDP echo on port 7007 and wrong-source injection from port 7008.
It sends no DNS queries. Its 24 checks across three MTUs require 27 exact peer
message receipts and 27 successful wrong-source transmissions; raw messages
and keys are never logged. Additional UDP-first lanes use a fresh peer per MTU.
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
client `fd77::2/128`. The `tests/ip` lane uses numeric loopback endpoints on
both outer families and checks the four inner/outer combinations plus IPv6-only
client configurations. It sends no DNS queries and changes no host interface,
route or resolver. The same pinned independent implementation supplies exact
payload receipt digests and wrong-sender injection evidence. Its IPv6 service
is directly attached to the in-memory stack; the routed IPv4 fixture retains
its separate routing checks. Security release gates remain unchanged.

The `tests/ip/mtu_path.py` lane puts a transparent loopback UDP size limiter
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
