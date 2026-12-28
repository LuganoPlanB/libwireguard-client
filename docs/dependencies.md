# Locked dependency inputs

The [2026-12-28 configuration review](advisories.md) refreshes the published
advisory assessment below. It distinguishes affected upstream versions from
disabled paths in this exact build. It does not change a pin, clear the external
engine-audit gate, or establish production readiness.

Reviewed 2026-12-26 for Linux x86_64 feasibility. `deps.lock` is the authoritative
machine-readable source identity and build-intent record. These inputs are
approved for local feasibility work; production readiness remains blocked by
the findings below. No cryptographic algorithms or protocol checks are changed.

| Input | Immutable identity | License and redistribution material |
| --- | --- | --- |
| noisetun | `ce8beedaca9533f500501e3037c7e74c171f74bb` | Apache-2.0 `LICENSE`; retain `NOTICE`, including MIT wireguard-go attribution |
| lwIP 2.2.1 | `77dcd25a72509eb83f72b033d219b1d40cd8eb95` | BSD-3-Clause `COPYING`; preserve source file notices |
| libsodium 1.0.23 | upstream point tarball; commit `b31e16007ab367999aa20228e6e47bb069dd0693` | ISC `LICENSE`; preserve notices, retain upstream `AUTHORS` with source |

The lock records each origin, Git tree where applicable, archive hash and
license/notice content hashes. noisetun's full source archive also contains
Wintun binaries with a separate license and a dual-licensed header. Those are
excluded from this Linux build and distribution. The lock's engine license
description does not relicense those files. Preserve upstream notices when
vendoring and recheck all selected source file licenses at packaging.

## Offline integrity gate

Obtain inputs explicitly outside the build. For noisetun and lwIP, use the
locked Git revision and the exact `archive_recipe` in `deps.lock`, redirecting
stdout to its `archive` filename. These are deterministic Git archives with
the named prefix, not GitHub auto-generated archives. Archive the commit rather
than a working directory; local edits must not enter the input. The verified
fixture checkouts provide the two starting commits without another download.
Git 2.47.3 produced the recorded bytes with `tar.umask=0002`.

For libsodium use the immutable point tarball from the locked HTTPS URL, not
`LATEST`, a moving `stable` tag or the host's 1.0.18 archive. The downloaded
SHA-256 matches the independently retrieved GitHub release asset digest
`7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4`.
The upstream tag resolves through tag object
`4d3871db9490f069a136fd280ce9a5dc74f22dcd` to the commit in the table;
GitHub reports its tag signature valid. A local detached tarball signature
verification was not performed. Hash equality detects altered bytes relative
to this reviewed lock; it is not an independent publisher-authentication proof.

Put all three archives in a local directory, then run from the repository:

```sh
cmake -DWGC_INPUT_DIR=/absolute/path/to/archives -P cmake/probes/VerifyInputs.cmake
cmake -S cmake/probes -B /absolute/path/to/probe-build -G Ninja \
  -DBUILD_TESTING=ON -DWGC_INPUT_DIR=/absolute/path/to/archives
cmake --build /absolute/path/to/probe-build
ctest --test-dir /absolute/path/to/probe-build --output-on-failure \
  --no-tests=error -L engine-fit
```

The standalone configure calls the gate before `project()`; missing or changed
archives fail before language enablement, extraction or compilation. It never
fetches or substitutes a system library. The clean test verifies all three
archives. Three negative tests independently append bytes to a scratch copy of
each archive, run the real configure entry point and require its named mismatch
diagnostic and absence of generated build files. Each test uses a fresh owned
directory and regular byte copies, so linked inputs and stale output symlinks
cannot redirect the append into an original archive. A regression uses only
disposable linked inputs, seeds stale output symlinks, invokes the corruption
check twice and verifies every original hash and symlink remains unchanged.
The archive hashes also bind the license files inspected in this review.

This child introduces input verification only. Until the production build is
added, each future build entry point must explicitly invoke the same gate.
Extract only successfully verified archives into owned scratch. Never reuse a
modified extracted source as a clean input or silently accept a changed hash.

## Intended static build

Keep upstream C sources in C. The reference Makefile inventories 26 noisetun
and 18 lwIP translation units; it is a feasibility starting point, not a
production source list. In particular its `wg_bind_std.c` and test channel
must be replaced by controlled production adapters. Do not copy fixture
executables, test coordination or GNU socket wrappers into the library.

For noisetun retain C17, `_POSIX_C_SOURCE=200809L`,
`WG_MEMORY_CONSTRAINED=1`, pthread support and the libsodium backend
(`WG_USE_OPENSSL=OFF` in upstream CMake; no `WG_USE_OPENSSL` definition in a
direct source build). Use target-local section flags and link `Threads::Threads`.
Do not include OpenSSL, standard host bind, OS TUN or command-line tools.
Exact API/link and worker requirements are the next device-probe gate.

Build libsodium out of source with `--disable-shared --enable-static --with-pic`
and ordinary `-O2`, retaining upstream runtime CPU dispatch and checks.
Do not use `-march=native`, custom crypto flags or `--enable-minimal` without
separate API coverage. Use ccache for compatible compilation when available.
Run upstream `make check`, then link the exact installed `libsodium.a` path.
`pkg-config --libs` or bare `-lsodium` can select a shared library and is not
the production closure rule. The current host's libsodium 1.0.18 smoke result
is historical toolchain evidence, not this dependency selection's runtime proof.
Compatibility with the pinned engine must be established by the L2.2 native
C/C++ probes before the dependency set is considered integration-ready.

lwIP uses an explicit project-owned `lwipopts.h`, `NO_SYS=1`, raw TCP/UDP and
raw IP netif, with sockets/netconn disabled. Keep SNMP, MQTT, SMTP, mDNS,
DHCP, ARP/Ethernet, PPP and 6LoWPAN absent from the source list and settings.
DNS remains disabled until its designated milestone. Static IPv6 input/output
is enabled for numeric TCP/UDP, while autoconfiguration, discovery, forwarding
and fragmentation remain disabled. This does not by itself mitigate the TCP
finding below. Static third-party closure still
allows documented libc and C++ runtime linkage; ELF import checks are required.

## Vulnerability review and release blocks

This is a defensive dependency suitability review, not a cryptographic audit.
Primary CNA records were retrieved from the CVE API on 2026-12-26; CISA's
published CSAF and upstream policy/release metadata were also checked. Public
searches are not proof that no other issue exists. Module exclusions below
are intended configuration requirements, pending actual object/import tests.

| Finding | Disposition and required gate |
| --- | --- |
| noisetun is pre-release and unaudited; only `main` receives fixes | Pin is suitable only for feasibility. Independent engine and integration security review, current main delta review, lifecycle/interop/egress evidence and resolved release-blocking findings are required before production. An old immutable pin does not receive fixes automatically. |
| CVE-2026-147166, lwIP TCP out-of-order receive-window handling; CNA includes 2.2.1 | Relevant to future TCP streams. Block network qualification and release until a reviewed upstream update/backport (CNA cites `3b94c1abb752ae416be47452b9c8c4a62a7eba22`) or a verified safe configuration is selected with regressions for out-of-order traffic. Do not suppress asserts or claim encryption makes the inner stack safe. |
| CVE-2026-133944, lwIP DNS response name comparison; CNA includes 2.2.1 | DNS is presently disabled. Block enabling the upstream resolver until a reviewed fix/update and malformed-response regressions pass. A configured resolver is still untrusted input. |
| CVE-2026-8836, lwIP SNMPv3; CNA includes 2.2.1 | SNMP excluded. Prove settings and source/object exclusion; any future inclusion reopens the advisory and requires the upstream fix. |
| CVE-2026-87121, lwIP MQTT; CISA includes releases through 2.2.1 | MQTT excluded. Same source/object exclusion gate; no MQTT use is authorized by this lock. |
| CVE-2026-91018, lwIP double free | CISA cites fix `f873b6295933e4149a2132adf3e9a2d2a676a5ec`; upstream commit identifies `src/netif/lowpan6.c`. 6LoWPAN excluded; verify exclusion. |
| CVE-2025-69277, older libsodium | Select current 1.0.23 rather than host 1.0.18. The maintained point release includes prior stable fixes. Upstream tests and exact engine API link/run remain mandatory; no custom crypto remediation. |

The requested lwIP pin is deliberately retained for initial feasibility, with
known risks recorded. Before building a network-capable production candidate,
the maintainer must resolve the TCP gate and refresh the full advisory inventory,
including additional disabled lwIP apps and DHCP. New findings with unresolved
reachability block release. No claim of production safety or complete advisory
coverage is made here.

Sources (reviewed 2026-12-26):

- [noisetun README and audit warning](https://github.com/runetale/noisetun/blob/ce8beedaca9533f500501e3037c7e74c171f74bb/README.md), [supported-version policy](https://github.com/runetale/noisetun/blob/ce8beedaca9533f500501e3037c7e74c171f74bb/SECURITY.md).
- [libsodium 1.0.23 release](https://github.com/jedisct1/libsodium/releases/tag/1.0.23-RELEASE), [immutable vs stable tarballs](https://download.libsodium.org/libsodium/releases/README.html), [installation and version policy](https://doc.libsodium.org/doc/installation).
- [TCP CNA record](https://cveawg.mitre.org/api/cve/CVE-2026-147166), [DNS CNA record](https://cveawg.mitre.org/api/cve/CVE-2026-133944), [SNMP CNA record](https://cveawg.mitre.org/api/cve/CVE-2026-8836).
- [CISA MQTT advisory](https://www.cisa.gov/news-events/ics-advisories/icsa-26-265-01), [CISA double-free advisory](https://www.cisa.gov/news-events/ics-advisories/icsa-26-265-02), [CISA machine-readable record](https://github.com/cisagov/CSAF/blob/develop/csaf_files/OT/white/2026/icsa-26-265-02.json).
- [libsodium CNA record](https://cveawg.mitre.org/api/cve/CVE-2025-69277).

## Updating

The production lifecycle adds a hash-checked lifetime-only patch in
`cmake/ports/noisetun/SecureTeardown.cmake`: upstream secure-zero is inserted
before all normal/partial peer and device frees. The adapter also checks the
pin's ignored worker-start failures, disposes unstarted RTC queues and removes
the sole peer without the close-time list allocation that can otherwise lose
its timer threads under OOM. See `porting.md` and the `lifecycle` regressions.
These corrections do not resolve any engine security, TCP, DNS, interop or
egress release block above. Pin updates must requalify the private structures,
four patch sites, cancellation/join order and failure cleanup before use.

The libwireguard-client maintainers own updates; the milestone writer proposes
each change and an independent reviewer accepts it. Refresh upstream supported
branches, releases, security reports and primary advisories before changing a
pin and again at release. Review source/license/notice deltas, obtain immutable
bytes, regenerate hashes deliberately, and rerun the corruption gate. Rebuild
the exact static dependency closure and run C/C++ API probes, Debug/Release
suites, worker/lifecycle checks, independent-peer interoperability and egress
tests affected by the update. Never roll a hash forward merely to make a failing
download pass. A required crypto rewrite, unsupported runtime or privileged
network path requires an engine decision before dependent work proceeds.

## Native device API feasibility

The locked noisetun engine can create and close a device with caller-supplied
memory-only TUN and bind tables on native Linux x86_64. The probe builds 23
explicit engine C files, excluding the standard bind, OS TUN, test channel,
UAPI server and fd-based rwcancel implementations. It links the exact locally
built static libsodium 1.0.23 archive. No vendor patch was required for these
Linux probes. This establishes API and worker integration feasibility, not
production security or WireGuard interoperability; the release blocks above
remain in effect.
GCC reports the same thread-name `-Wformat-truncation` warnings at
`src/device/wg_device.c:342,348` recorded in the baseline; Clang reports no
warnings in this probe build. The warnings were retained without vendor edits.

| Target and compiler | Engine / bridge / caller ABI | Native results | Missing symbols / patches |
| --- | --- | --- | --- |
| Linux x86_64, glibc 2.41, GCC 14.2.0 | C17 engine and separate C17 bridge; C17 and strict C++20 callers | Debug and Release: 9/9 tests each; libsodium upstream suite 103/103 | None at link; no vendor source patch |
| Linux x86_64, glibc 2.41, Clang 19.1.7 | Same C ABI and source list, Clang/Clang++ drivers | Debug and Release: 9/9 tests each; libsodium upstream suite 103/103 | None at link; no vendor source patch |

Both compilers reject direct inclusion of the pinned `wireguard.h` under strict
C++20: `wg_error.h:77` uses C99 array designators, `wg_types.h:135` a compound
literal, and `wg_messages.h:138` a flexible array member. GCC also diagnoses
conflicting C/C++ linkage for `wg_key_zero` at `wireguard.h:278`. Do not relax
first-party C++ language rules or recompile the engine as C++. The narrow
`probe_bridge.c` includes vendor headers in C and exposes only the independent,
self-contained `probe_bridge.h`. It is compiled as a separate strict C17
target. Its callback assignment is checked with incompatible-pointer errors
enabled. The C++ consumer supplies an `extern "C"` TUN read callback with the
exact `int(void *, uint8_t **, int *, int, int)` signature. Exceptions remain
inside C++ entry points and callbacks.

The C test creates and closes a down device and checks both close callbacks.
The C++ test starts the engine with two blocking memory callbacks, waits until
both the TUN reader and bind receiver have entered, then closes the device.
Each adapter records cancellation, active callbacks and close; close is accepted
only after cancellation and zero active calls. Three complete cycles run with
`WG_INLINE_CRYPTO=1`, and three more with `WG_INLINE_CRYPTO=0` to exercise the
crypto worker/sequential-worker shutdown path. CTest imposes finite deadlines.
There is no peer, packet exchange, protocol handshake or application traffic
in these probes. Peer timer behavior, partial-start failure injection and
production queue pressure still need their later lifecycle tests.

The archive and both executables pass `nm` checks for absence of standard bind,
OS TUN and named host socket/resolver symbols. Actual ELF `NEEDED` entries are
`libc.so.6` for the C caller. The C++ caller imports `libstdc++.so.6` and
`libc.so.6`, plus `libgcc_s.so.1` in GCC Debug and both Clang variants;
Clang additionally imports `libm.so.6`. There is no shared sodium, OpenSSL,
libatomic or separate pthread import on this glibc. A linker/import check is
not a process syscall observer and cannot establish the later egress guarantee.

### Worker and platform inventory

These are source observations at the locked pin, corroborated where stated by
the native archive's unresolved system symbols and successful final links:

| Dependency | Current source and native evidence | Port strategy / required later gate |
| --- | --- | --- |
| Threads and locks | `src/platform/wg_platform.h`, device, queues, workers, rate limiter and timers use pthread mutexes, rwlocks, condvars, once, create/join; final link resolves them in glibc | Keep vendor C and `Threads::Threads` private. Native callbacks must wake before joins; exercise failure and lifecycle cases before production. |
| Linux worker wakes | `src/workers/wg_send.c:112`, `wg_receive.c:111` and `wg_seq_wake.h:41` issue `SYS_futex` wait/wake; `src/device/wg_spsc.c:134` creates eventfd with close-on-exec | Isolate vendor platform work; an ordinary UDP wrapper cannot abstract these away. Linux kernel eventfd/futex support is part of this target. Worker-mode probe exercises startup/stop, not throughput. |
| Clocks and timers | Device/rate limiting use monotonic time; `src/timers/wg_timers.c` uses condvar clock attributes, timed waits and timer threads; wall time is used for protocol timestamps | Keep monotonic deadlines distinct from realtime protocol needs. Peer timers are source/link coverage only in this probe; require live-peer timer tests later. |
| Atomics, alignment and extensions | C11 `_Atomic`, `_Alignas(64)`, x86 pause builtin, GCC/Clang packed attributes and `__builtin_clz`; device/worker arrays use `posix_memalign` | No libatomic dependency observed on x86_64. Keep extensions in vendor C and recheck alignment, builtins and atomic ABI on every new architecture. |
| Entropy and crypto runtime | Engine imports sodium initialization, randombytes and documented crypto APIs; resolved from the exact archive | Upstream sodium configure selects GNU23 on these compilers; retain its generated flags and CPU dispatch. Both upstream functional suites pass. No crypto rewrite or algorithm change is needed. |
| Endpoint and endian types | Vendor `wg_types.h` imports POSIX socket address headers; `wg_messages.h:182-210` converts little-endian wire values using compiler byte-order macros and bswap on big-endian targets | Hide endpoint structs behind the C adapter. Only native little-endian LP64 ABI is tested. No big-endian or ARM64 claim. |
| Topology and environment | `wg_device.c` queries CPUs, reads Linux topology, names/affinitizes threads and reads `WG_INLINE_CRYPTO`; corresponding libc/GNU pthread imports are present | Keep these in vendor integration; later measured limits must account for workers and environment influence. No affinity success or fixed thread count is claimed. |
| Standard transport and fd cancellation | `wg_bind_std.c`, OS TUN and `wg_rwcancel.c` have independent socket/fd behavior; rwcancel uses nonblocking descriptors, pipe/poll on Linux | Excluded from this link. Supply immutable-peer bind and owned packet adapters with cancellation. Source/link exclusion does not validate the future real UDP adapter. |

The pinned `up_locked` calls bind `open` but does not propagate a negative
return (`wg_device.c:375-382`). Production startup must check/preopen its outer
transport before reporting readiness, or apply a reviewed isolated lifecycle
correction; do not treat successful `wg_device_up` alone as proof that bind
startup succeeded. This probe uses a successful memory bind and does not test
that failure path. `wg_device_close` frees its handle: the owning adapter must
clear it and never call through the old pointer again.

Other operating systems and ABIs are unverified. A future Windows backend
requires Winsock/native synchronization and vendor worker requalification;
Apple needs its POSIX/lifecycle and packaging checks; Android needs NDK/JNI
integration and native ARM64 evidence. None is added or supported by these
probes. Reuse interface tests only after reviewing all vendor worker, timer,
entropy, alignment and cancellation assumptions for that target.

### Reproducing the probes

First verify all archives as above. Extract the locked libsodium archive into
owned scratch, configure and build it in a separate directory for each compiler:
use `CC=gcc` or `CC=clang`, `CFLAGS=-O2`, `--disable-shared --enable-static
--with-pic --prefix=/absolute/scratch/sodium-install`. Run upstream `make check`
and `make install` there, never into the system prefix. This upstream configure
selects `gcc -std=gnu23` / `clang -std=gnu23` on the tested host; preserve its
configured compiler and flags. The captured builds use GNU Make target-specific
`%.lo` and `%.o` compiler overrides to prepend ccache only to compilation,
with `V=1` to verify actual compiler commands. Link commands remain uncached.

From the repository, repeat for GCC/G++ and Clang/Clang++, with clean separate
Debug and Release binary directories and the corresponding sodium prefix:

```sh
cmake -S cmake/probes -B /absolute/scratch/device-gcc-Debug -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug -DCMAKE_C_COMPILER=gcc -DCMAKE_CXX_COMPILER=g++ \
  -DCMAKE_EXPORT_COMPILE_COMMANDS=ON -DBUILD_TESTING=ON -DWGC_PROBE_DEVICE=ON \
  -DWGC_INPUT_DIR=/absolute/path/to/archives \
  -DWGC_SODIUM_PREFIX=/absolute/scratch/sodium-install-gcc
cmake --build /absolute/scratch/device-gcc-Debug --verbose -j4
ctest --test-dir /absolute/scratch/device-gcc-Debug --output-on-failure \
  --no-tests=error -L engine-fit -V
```

The build automatically uses ccache when available, preserving an explicit
launcher setting. Verbose commands show 23 C engine units, one C bridge, one C
caller and one C++ caller; vendor C has `-std=c17`, first-party C++ `-std=c++20`.
The device option defaults off so the original archive-integrity tests still
run without a compiler or built sodium. Device builds are limited to Linux
x86_64 and require the exact static archive path; no dependency fetch occurs.
