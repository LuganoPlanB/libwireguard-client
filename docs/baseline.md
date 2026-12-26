# Native Linux baseline

Observed on 2026-12-26 (UTC), as an ordinary user without installation or
machine configuration changes. This standalone preflight is test scaffolding;
it is separate from the production library and the supplied echo experiment.

## Repository starting point

The source repository is `libwireguard-client/` inside the supplied workspace.
Its initial `main` commit is `77bd554072359b9b55bc7f99ea4e84d23098deef`
(`chore: ignore local Debug and Release build directories`). It contains only
`.gitignore`; there was no existing build or test suite. Work proceeds on
`feature/libwireguard-client`. The two supplied inputs remain outside this
repository and are preserved.

## Available prerequisites

| Item | Observed value |
| --- | --- |
| OS and architecture | Linux 6.12.118+deb13-amd64, x86_64 |
| libc | glibc 2.41 |
| Identity | UID/GID 1001; supplementary group 65534 |
| Privilege | Inheritable, permitted, effective, bounding and ambient capabilities all zero; NoNewPrivs=1 |
| Native C/C++ | `/usr/bin/cc`, `/usr/bin/c++`: GCC 14.2.0 (Debian 14.2.0-19) |
| CMake / CTest | 3.31.6 / 3.31.6 |
| Ninja / GNU Make | 1.12.1 / 4.4.1 |
| ar / nm / readelf | GNU Binutils 2.44 |
| pkg-config / Git | 1.8.1 / 2.47.3 |
| unzip | Info-ZIP UnZip 6.00 |
| Compiler cache | ccache 4.11.2; verified in actual compile commands |
| libsodium | 1.0.18; `/usr/include/sodium.h`, `/usr/lib/x86_64-linux-gnu/libsodium.a` |

The inventory ran `command -v` and version queries for each tool, plus
`uname -srm`, `getconf GNU_LIBC_VERSION`, `id`, capability fields from
`/proc/self/status`, and the libsodium pkg-config version/include/lib queries.
Required prerequisite checks exited zero. The static archive was inspected
with `readelf -h` and successfully linked and called in both native variants.
For identification (these are host inputs, not production dependency pins):

```text
SHA-256 sodium.h:   510bd520da2545bc9cfe3060230f4dffb345f1e96ccf25b53e4b8a3d73d1984b
SHA-256 libsodium.a: 833a51696619af739e0c22f130bcdb7240bf2287f28d921c720a275c977d6eb6
```

## Standalone smoke checks

From `tests/preflight`, choose an absolute scratch directory outside the source
tree as `preflight_scratch`. Run the following for `variant=Debug` and then
`variant=Release`, using different build directories:

```sh
cmake -S . -B "$preflight_scratch/build-$variant" -G Ninja \
  -DCMAKE_BUILD_TYPE="$variant" -DBUILD_TESTING=ON \
  -DCMAKE_C_COMPILER_LAUNCHER=ccache \
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON
cmake --build "$preflight_scratch/build-$variant" --verbose
ctest --test-dir "$preflight_scratch/build-$variant" \
  --output-on-failure --no-tests=error -V
```

If ccache is unavailable on another host, omit its two launcher options.
The project creates `libpreflight.a` from C++20 with extensions disabled and
one C entry point declared by the self-contained `smoke.h`. Separate C17 and
C++20 callers use that header. The C file is compiled with `cc -std=c17`,
and the final executable is linked with the C++ driver. Build output confirms
all three compilations use ccache and links name the sodium **archive**.
`Threads::Threads` is linked; glibc 2.41 provides pthread functionality in libc,
so this host requires no separate pthread shared-library import.

Each caller initializes static sodium, creates and joins a C++ worker, uses
`std::span`, binds an IPv4 UDP socket to loopback with an ephemeral port, and
checks close. Exceptions are contained inside the C entry point. Each ELF
check runs `readelf -d` and rejects imports outside the listed system runtimes,
including any shared libsodium import. All four tests carry label `baseline`
and a ten-second timeout. Add `-L baseline` for focused selection.

| Native variant | Configure / build exits | CTest executed / passed / failed / skipped |
| --- | --- | --- |
| GCC Debug | 0 / 0 | 4 / 4 / 0 / 0 |
| GCC Release | 0 / 0 | 4 / 4 / 0 / 0 |

Both callers printed successful ABI, worker, static sodium and UDP results.
Debug ELF imports were `libstdc++.so.6`, `libgcc_s.so.1`, `libc.so.6`;
Release imports were `libstdc++.so.6`, `libc.so.6`. Static sodium does not mean
a fully static executable: the C++ and system runtimes remain system link
requirements. This preflight establishes native build and ordinary UDP access,
not production transport behavior.

## Optional inventory and limits

Clang/Clang++ 19.1.7 are installed; the full preflight has not been run with
Clang. Separate minimal GCC C++20 thread programs compiled and ran with
`-pthread -fsanitize=address`, `-fsanitize=undefined`, and `-fsanitize=thread`;
all six compile/run commands exited zero. These establish sanitizer availability,
not sanitizer coverage of the future library. An independent Python IPv6 UDP
socket bound to `::1` and closed successfully (exit zero).

Missing optional tools: `strace`, `ltrace`, `musl-gcc` (`command -v` returned
127 for each). No tracing or musl compatibility result is claimed. No required
L1.1 prerequisite is missing. Production dependency maintenance/security
selection remains a subsequent check.

## Reference echo reproduction

Both supplied inputs match their recorded SHA-256 values:

```text
Embedded_WireGuard_Plan.md: 820e4727cbbacf010406592332dfd44d496d66650814e20d7245a224cd9f9f6b
Pure_C_WireGuard_Test.zip:  c50050f6441f03253d00b729c7e947ef14bd538794508aa1e0887f8ca5de39d8
```

`unzip -t Pure_C_WireGuard_Test.zip` exited zero for all seven files. Archive
paths are relative, contain no parent traversal, and have no symlinks. The
fixture was extracted into the assigned scratch directory, outside production.
All seven files were read; their extracted bytes still match the ZIP:

| File | Purpose |
| --- | --- |
| `README.md` | Requirements, pinned dependency recipe and proof-of-concept limits |
| `Makefile` | C17 source inventory, explicit dependency fetch, archive, two endpoint links and runner |
| `endpoint.c` | Fresh keys, peer/device setup, raw IPv4 TCP echo, handshake/counter checks |
| `runner.c` | Fork/exec two endpoint processes, inherited test descriptor and both exit checks |
| `loopback_guard.c` | GNU linker wrappers for host socket and bind calls from linked objects |
| `port/arch/cc.h` | lwIP platform types, diagnostics and sodium-backed test randomness |
| `port/lwipopts.h` | Single-owner raw IPv4 stack configuration; no lwIP sockets, netconn, DNS or inner IPv6 |

The README's explicit `make deps` step was run after checking the Makefile
pins. Both clean dependency checkouts were verified with `git rev-parse HEAD`
and `git status --porcelain=v1` before the build and again after execution:

| Dependency | Origin | Exact HEAD | Git tree |
| --- | --- | --- | --- |
| noisetun | `https://github.com/runetale/noisetun.git` | `ce8beedaca9533f500501e3037c7e74c171f74bb` | `ffe9f88a1556cacbefcdc0d6d7cc4923b432fe40` |
| lwIP | `https://github.com/lwip-tcpip/lwip.git` | `77dcd25a72509eb83f72b033d219b1d40cd8eb95` | `260547a417890e813eaac769f4fcbdaec75686b2` |

The native build/run command, from the extracted fixture directory, was:

```sh
timeout --signal=TERM --kill-after=5s 90s \
  make -j4 check '--eval=build/%.o: CC := ccache cc'
```

The GNU Make pattern variable enables ccache only for object compilation,
leaving the original three final link commands on `cc`. The log contains
44 cached compiler invocations and three uncached links. The original source
and Makefile were not edited. For offline repetition, supply
`NT=/absolute/path/to/noisetun LW=/absolute/path/to/lwip` at the exact revisions
above instead of fetching them. The default fixture uses `-Os` and pkg-config's
shared sodium selection. Its build emitted two upstream `-Wformat-truncation`
warnings for thread names in `wg_device.c:342` and `:348`; these are recorded,
and no build error occurred.

The runner owns an AF_UNIX `SOCK_SEQPACKET` socket pair and launches separate
server and client executables. Descriptor 3 exchanges their fresh public keys,
ephemeral outer UDP ports, readiness and completion markers. Secret keys and
the random application payload are not logged or persisted. Each endpoint
generates a fresh test keypair, sets its private key on the device, zeros the
local secret buffer, and adds the other endpoint as its single peer.

The standard outer UDP adapter opens both families; the guard binds them to
`127.0.0.1` and `::1`. Both loopback bind/close probes passed. Peer endpoints
use the exchanged IPv4 loopback UDP ports. This fixture prerequisite does not
establish a production requirement for an IPv6 outer socket.

Inside the tunnel, the server owns `10.77.0.1` and the client `10.77.0.2`, with
the other address allowed as a `/32`. The raw lwIP netif has MTU 1420 and uses
the upstream in-memory channel adapter. Only raw IPv4 TCP is enabled; the
server listens at inner port 8079. One endpoint thread polls inbound packets
and lwIP timers at five-millisecond intervals; noisetun has its own workers.
The client sends 4096 fresh random bytes, the server echoes them, and the
client compares every received segment against the original bytes.

The watchdog-protected check exited zero and printed
`PASS: separate client and server`. In that run:

| Role | Application bytes received | WireGuard TX / RX bytes | Exit |
| --- | --- | --- | --- |
| Client | 4096, compared byte for byte | 4644 / 4588 | 0 |
| Server | 4096, echoed | 4588 / 4724 | 0 |

Both zero exits follow from the runner's `waitpid`, `WIFEXITED` and
`WEXITSTATUS == 0` checks. Each endpoint checks `last_handshake_sec > 0`,
positive TX and RX counters, completion and exactly 4096 bytes before its
success output. Thus the successful run records both completed-handshake gates;
the fixture does not print the actual handshake timestamp. Its inner deadline
is eight seconds and each endpoint also sets a twelve-second alarm.

`readelf -d` shows `libsodium.so.23` and `libc.so.6` for both endpoints and
only `libc.so.6` for the runner. `nm` confirms `__wrap_socket` and `__wrap_bind`
in the endpoint executable. The guard rejects host TCP socket requests and
forces local UDP binds for linked objects; GNU `--wrap` does not intercept
hidden calls inside shared libraries. It also does not constrain every send
destination or arbitrary application code. It is test scaffolding, not a
production network boundary.

This reference uses a test-only inherited coordination descriptor, noisetun's
internal test channel (which can block on a full TX queue), fail-fast checks and
process-exit reclamation of lwIP state. It establishes one local echo between
two instances of the same engine, without privilege or host networking changes.
It does not establish independent-peer interoperability, remote egress, DNS,
flow concurrency, orderly library lifecycle or a public API. The fixture,
guard, dependency clones and binaries remain outside the production tree.

## Local evidence

The execution evidence is retained under the assigned task directory's `l1/`:
`inventory.json` records exact inventory commands, outputs, times and exits;
`checks.json` records exact Debug/Release commands, original observation times,
elapsed times and SHA-256-bound complete capture paths; `optional.json` records
the sanitizer commands/exits and the IPv6 result. `fixture-inspection.json`
retains the input/archive checks, seven file digests, clean dependency revision
checks, ELF imports and binary identities. The fixture capture retains build
warnings and sanitized endpoint counters; `fixture-checks.json` binds those
logs to exact commands and exits. The supervisor receives the candidate digest
and complete manifests with these references. These local evidence files are
not installation or distribution prerequisites.
