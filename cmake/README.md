# Build and test on Linux

Put the three archives from [the dependency lock](../docs/dependencies.md)
in a local directory. From the repository root, run the offline build.

```sh
cmake -S . -B /absolute/scratch/debug -G Ninja -DCMAKE_BUILD_TYPE=Debug \
  -DBUILD_TESTING=ON -DWGC_INPUT_DIR=/absolute/path/to/archives
cmake --build /absolute/scratch/debug --verbose -j4
ctest --test-dir /absolute/scratch/debug --output-on-failure --no-tests=error
```

## Test the SDK

The default suite runs without a peer. To test the installed SDK, configure
with `WGC_INTEROP_LAB_BINARY` pointing to the [local peer](../docs/peer.md).
Run `ctest --test-dir BUILD --output-on-failure --no-tests=error -L distribution`.
Without the peer this selects no tests and must fail.

## Build directories and compilers

Repeat with a separate Release directory. Native Linux x86_64 GCC and Clang
are supported for this build step. The archive gate runs before compiler
detection. Every configure replaces only its owned private extracted/build/install
tree. A build-path-bound `.wgc-owned` marker identifies that namespace; an existing
unmarked tree, mismatched marker, symlink root or symlink marker is rejected with
its data intact. Keep archive inputs outside `private-deps`, including symlink
targets of individual archives; these are rejected before replacement even if
the tree has a valid marker. An input alias inside the tree pointing to external
archives is also rejected, preserving the pathname required by extraction.
Do not store edits or hand-built dependencies in
the marked tree. Older unmarked builds must use a fresh binary directory rather
than adopting or deleting the existing data. Neither a system sodium
prefix nor a package search can substitute for the locked input.
The newly written marker also invalidates every selected vendor object, so
restoring archive timestamps cannot reuse objects from edited extracted sources.

Sodium retains upstream configure's language selection, `-O2`, CPU dispatch and
OS-backed `sysrandom` entropy. Its static-only upstream build uses compile-only
ccache when selected; link commands use the configured compiler directly. Its
upstream suite is registered separately from the private init/cleanup smoke.
First-party code uses strict C++20 and the test's narrow C unit uses C17.

## Private dependencies

The stack owner supplies lwIP's `sys_now` via the portable clock. A clock
failure freezes the tick and stops stack processing. Tests cover failed
startup, errors during use and restart.

The explicit object targets select 23 noisetun and 21 lwIP C17 files. They omit
standard bind, OS TUN, fd cancellation, UAPI, test channels, daemon and fixture
programs, optional crypto backends and all lwIP application modules. The port
disables sockets, netconn, ARP, Ethernet, DHCP, multicast discovery, DNS,
fragmentation and forwarding. IPv6 uses static assigned unicast addresses;
autoconfiguration, router solicitation, DAD and MLD are disabled explicitly.
Numeric IPv4/IPv6 TCP and connected raw UDP are integrated; the
known TCP advisory and all release blocks in `docs/dependencies.md` still apply.
The local functional TCP lane does not establish production readiness.
The explicit `TCP_CALCULATE_EFF_SEND_MSS` setting derives per-family MSS from
the configured inner netif MTU below the fixed ceiling. Opt-in `mtu` tests use
the same prebuilt independent peer as `dual-stack`, with a loopback userspace
size limiter; no host route, MTU, firewall or resolver changes are required.

Keep vendor headers, definitions and C++20 requirements private. Register
each new source and header with the [portability checks](../docs/porting.md).
Run the standalone `tests/platform` project as well as the top-level tests.
Use `cmake --install` to stage the [SDK](../docs/sdk.md).

## Static archive and namespace

The `wireguard-client` STATIC target produces `libwireguard-client.a`, containing
twenty-five distinct relocatable ELF members: `vendor.o`, `clock.o`, `runtime.cpp.o`,
`api.cpp.o`, `api_operation.cpp.o`, `config.cpp.o`, `config_backend.cpp.o`,
`policy.cpp.o`, `packet_validation.cpp.o`, `udp.cpp.o`, `bind.cpp.o`,
`bind_bridge.c.o`, `packets.cpp.o`, `packets_bridge.c.o`, `owner.cpp.o`,
`lifecycle_api.cpp.o`, `tunnel.cpp.o`, `engine.cpp.o`, `engine_bridge.c.o`,
`stream.cpp.o`, `stream_api.cpp.o`, `datagram.cpp.o`, `datagram_api.cpp.o`,
`resolver.cpp.o` and `resolver_api.cpp.o`.
The API/config objects implement the error-name and validation queries documented in
`docs/api.md`. GNU `ld -r --whole-archive` absorbs every object in the locked
sodium archive together with the explicit noisetun/lwIP objects. This retains
upstream implementation/CPU dispatch and resolves local basename collisions
before creating the archive. There are no nested archives and no C++ standard
library or compiler runtime objects in it. Native GCC and Clang builds use the
verified Linux ELF tools; other object formats need a separately tested recipe.

The build enumerates vendor definitions, then uses objcopy to apply the same
`wgc_private_` symbol mapping to definitions and references, including `sys_now`
and its separate C++ clock implementation. Undefined system services keep their
original names. Generated `private-deps/bundle/vendor_prefix.h` must precede
upstream headers in C bridges. Keep its include path private.
The namespace is reserved to the library. Private clock C bridge functions and
the C/C++ probe declarations are not the public API.

For Clang ELF ASan, preserve only the exact common eight-byte compiler guard
`___asan_globals_registered` after verifying its registration-runtime import.
Vendor and ordinary objects share one final `asan_globals` section; privatizing
the per-image guard registers that section twice and aborts before main.
No vendor global is exempted. The instrumented closure regression checks the
mapping, one final guard, and real C entry/validation execution with all sanitizer
checks enabled. Ordinary builds also check that no such guard was privatized.

Both C17 and C++20 consumers link the explicit archive path with the C++ driver
and `-pthread`. Whole-archive tests prove every object resolves; their linker
maps prove all three dependencies and the production clock/backend are reached.
The collision fixture owns independent sodium/noisetun/lwIP/timer names and
checks its functions retain their own behavior while the bundle initializes.

Final linkage supplies libc, the ordinary C++ standard library and compiler
runtime through the C++ driver. Depending on compiler/configuration it may also
use system libm, pthread or rt. The glibc ELF loader `ld-linux-x86-64.so.2` can
appear as a direct system dependency: full upstream PIC sodium contains TLS
references to `__tls_get_addr`. This is independent of vendor closure; no shared
sodium, noisetun, lwIP or OpenSSL library is allowed. A fully static libc/C++
runtime consumer is not claimed here. Do not copy those system runtimes into
the archive. The installer copies verified license files and `deps.lock`
from `private-deps/licenses/`.

The `resolver` tests check the library's DNS parser. To test transport too,
rebuild the independent peer from `tests/interop` and supply its path at
configure time. The SDK does not link Go or the lwIP DNS application.
