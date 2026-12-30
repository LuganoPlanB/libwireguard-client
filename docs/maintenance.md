# Maintain the library

For agents and maintainers working from a checkout. For app integration,
start with the [SDK guide](sdk.md) and [agent checklist](../AGENTS.md).

- Check [platform boundaries](porting.md) before changing a backend.
- Keep the two compiled examples in [the API contract](api.md) in sync with
  the public header. Run the [peer lab](peer.md) and [egress checks](verification.md)
  for transport changes.
- Review [dependencies](dependencies.md), [advisories](advisories.md) and
  [release checks](release.md) before packaging.

## Build the API site

Run `doxygen Doxyfile` from the repository root with Doxygen 1.17.0.
Open `out-docs/html/index.html`. Only the app quickstart and public header
belong in the site. Pull requests build the site with warnings treated as
errors. Select **GitHub Actions** in **Settings → Pages** before deploying
from `main`. The workflow publishes only the generated HTML directory.

## Build natively on Linux x86-64 with glibc

Put the three archives from `deps.lock` in a separate directory.
Build offline from the repository root.

```sh
cmake -S . -B /absolute/scratch/release -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=OFF \
  -DWGC_INPUT_DIR=/absolute/verified-archives
cmake --build /absolute/scratch/release --parallel 4
cmake --install /absolute/scratch/release --prefix /absolute/SDK
```

## Rebuild from the client archive

The Linux archive includes the matching source and pinned inputs. Follow the
[AArch64 setup](sdk.md#link-a-static-aarch64-app), then use CMake 3.20 or newer,
Ninja, Bash and `readelf` to rebuild offline. Keep the new install separate
from the downloaded SDK.

```sh
scratch=$(mktemp -d)
(
  cd "$client/source"
  export WGC_INPUT_DIR="$PWD/inputs"
  bash ci/musl.sh arm_64 "$scratch/build" "$scratch/sdk"
)
```

The script verifies the target machine and static linkage of `portable-c17`
and `portable-client`, then checks the installed files against their manifest.

Set `SDK="$scratch/sdk"` to use the rebuilt library.
CI uses [dyne/musl-action](https://github.com/dyne/musl-action) with
[one toolchain version per release](release.md#automated-prereleases).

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

## TLS lab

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

## Package the Windows SDK

To prepare redistribution, create an LF-separated source inventory from
`git ls-files`, adding each reviewed new source path before the milestone
commit. Transfer only those files and the three verified `deps.lock` archives
to the native test host. Pass `-DWGC_SOURCE_MANIFEST=C:/scratch/source-files.txt`
when configuring the producer. Build, then `cmake --install` into a new prefix.
Without that option a developer install omits matching source and is incomplete
for redistribution. `tests/windows/sdk.Tests.ps1` requires the inventory,
builds/installs both configurations, validates checksums, dependency notices,
source bytes and CRT directives, runs rejection controls and creates the Release
zip in its owned work directory. Its `package.json` records zip size and SHA-256.
Pass `-Version 0.1.0` to that runner (or set `WGC_VERSION` in its process) to
select the release version without a `v` prefix. The runner passes that value
as `-DWGC_VERSION` to both producer configurations and checks the installed
build info, SBOM and CMake version against it. Direct producer builds must also
pass `-DWGC_VERSION=...`; setting the environment alone does not override the
CMake cache. The existing `ci/package.sh` assembles Linux artifacts only.
The separate relocated-client lane must qualify the resulting zip before use.

Run the Windows relocation lane from an owned transferred source tree without
`.git`, with a new sibling work directory:

```text
pwsh -NoLogo -NoProfile -File tests/windows/sdk-relocated.Tests.ps1 -WorkDirectory C:\scratch\consumer-work -InputDirectory C:\scratch\inputs -SourceManifest C:\scratch\source-files.txt -GoProxyDirectory C:\scratch\proxy -Version 0.1.9
```

The runner first repeats the SDK installation/package gate, extracts its Release
zip to a path containing spaces, and copies the installed C17 and C++20 public
examples into an independent source directory. It temporarily renames the owned
producer source and build directories, verifies their original paths are absent
in CMake and the peer test, and restores them on exit. This is a controlled
missing-path test. Keep unrelated work out of those transferred directories.
It builds both examples through `WireGuardClient::Client` and explicit MSVC
compile/link commands, checks PE imports and static-library origins in linker
maps, and requires independent TCP/UDP byte/hash receipts for all four binaries
in inline and worker modes. Missing-library and mixed-CRT controls must fail.
Go is needed only for the local reference peer; its module proxy must contain
the pinned `source/tests/interop/go.mod`/`go.sum` inputs. The lane uses that file
proxy offline, verifies modules and exchanges synthetic provisioning over private
pipes. It does not install Go or add a runtime dependency to the SDK.

For distribution builds, a first-party MSBuild import disables sodium's `/FC`
full-path diagnostics so its relative source operands remain relative in
assertion filenames. It preserves assertions, debug information, CRT,
optimization and upstream source. Sodium's producer tools receive process-scoped
`TEMP` and `TMP` directories under the mapped build root, including CVTRES
resource-object scratch; MSBuild node reuse is disabled for this package build.
The host environment is unchanged. The raw path gate rejects producer references
in runtime code or data; package processing never rewrites those bytes.

Package assembly copies the producer objects and maps
only directory prefixes in recognized CodeView path fields to equal-width
virtual roots (`W:\` followed by underscores). The original compiled archives
stay intact. A byte audit requires all other bytes, including executable code,
data, relocations and symbols, to remain identical. Namespace isolation and
flat-archive checks then run on those copies; the librarian receives relative
member paths. Unknown producer references fail the build. Both installed
configurations are scanned for raw ASCII/UTF-16 producer paths, with an additional
user-profile and system-temp path check independent of the configured roots. This preserves
Debug CRT and checks, but the SDK does not provide usable producer PDB paths or
a standalone source-debugging package. Keep the original build and its PDBs
for local debugging; do not rely on the packaged virtual paths for that purpose.

## Test a relocated SDK

Build the [local peer](peer.md) first. Run these commands from the source tree.

```sh
cmake -S . -B /absolute/scratch/qualification -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DWGC_INPUT_DIR=/absolute/verified-archives \
  -DWGC_INTEROP_LAB_BINARY=/absolute/scratch/interop-lab
cmake --build /absolute/scratch/qualification --parallel 4
ctest --test-dir /absolute/scratch/qualification --output-on-failure \
  --no-tests=error -L distribution
```

The `distribution` test requires the peer, bubblewrap and pkg-config. Without
the peer CMake omits the test, so keep `--no-tests=error`. The test hides
the producer directories and builds C17 and C++20 consumers offline. It
checks CMake, explicit links, pkg-config, peer receipts, archive symbols,
linker maps and ELF dependencies.

## Debug a relocated build

GCC and Clang map source and build paths to virtual roots, including in
the sodium build. Debug archives retain DWARF line tables. In GDB, point
those roots at the matching checkout and build directory.

```text
set substitute-path /wireguard-client/source /actual/source
set substitute-path /wireguard-client/build /actual/build
```

Run the [release checks](release.md) on the exact archives you plan to ship.
