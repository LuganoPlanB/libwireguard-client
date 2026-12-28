# Linux build baseline

On 2026-12-26 an unprivileged user ran the toolchain checks and the supplied
echo fixture on Linux. These are historical results. For the shipped SDK,
see [the release assessment](release-audit.md).

The initial commit `77bd554072359b9b55bc7f99ea4e84d23098deef` contained
only `.gitignore`. The two reference inputs below live outside the repo.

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

The initial preflight used GCC. Clang 19.1.7 was available. Minimal threaded
programs ran under ASan, UBSan and TSan separately. An IPv6 UDP probe bound
to `::1`. The host lacked `strace`, `ltrace` and `musl-gcc`. None was required
for the smoke tests.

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

The runner launches two processes. They exchange fresh public keys, ports
and readiness signals over an inherited Unix socket on descriptor 3. The
guard binds outer UDP to `127.0.0.1` and `::1`. Only the fixture requires
both families.

The client at `10.77.0.2` sends 4,096 random bytes to `10.77.0.1:8079` over
inner IPv4 TCP. Each side allows the other's /32. The raw lwIP interface
uses MTU 1420 and polls every 5 ms. The client compares every echoed byte.
Neither side logs keys or payloads.

| Role | Application bytes received | WireGuard TX / RX bytes | Exit |
| --- | --- | --- | --- |
| Client | 4096, compared byte for byte | 4644 / 4588 | 0 |
| Server | 4096, echoed | 4588 / 4724 | 0 |

Both processes checked the handshake timestamp, counters and byte count
before exiting successfully. The fixture prints no handshake time. Its
inner deadline is eight seconds, with a twelve-second process alarm.

The endpoints link `libsodium.so.23` and `libc.so.6`. The runner links only
libc. The socket and bind wrappers block linked host TCP calls and restrict
local binds. Hidden calls in shared libraries can escape those wrappers.

This fixture uses the same engine at both ends, a blocking test channel and
process-exit cleanup. Use [the independent peer](peer.md) for interoperability
and [guest tests](verification.md) for egress.
