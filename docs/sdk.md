# Relocatable Linux SDK

The supported client target is Linux x86_64 ELF with glibc. The implementation
uses C++20; the public header uses C17 and has no C++ or vendor header dependency.
Version 0.1.0 labels experimental artifacts, not production qualification.
Install Debug and Release in separate prefixes; do not overlay configurations.
Relative `CMAKE_INSTALL_LIBDIR`, `CMAKE_INSTALL_INCLUDEDIR` and
`CMAKE_INSTALL_DATADIR` may be selected at configure time. Absolute paths and
parent-directory escapes are rejected. `DESTDIR` staging is supported.

Move or copy the complete install prefix, including paths containing spaces.
The archive contains all selected noisetun, lwIP and static libsodium objects.
No shared vendor library, test backend, fixture, TUN driver or service is needed.
System dependencies remain libc, libstdc++, the compiler runtime and threading;
libm, librt or the glibc ELF loader may also appear. Use the C++ driver for final
linkage and `-pthread`. A fully static musl executable is unverified.

For CMake, enable both C and CXX in the consuming project:

```cmake
cmake_minimum_required(VERSION 3.20)
project(my_client LANGUAGES C CXX)
find_package(WireGuardClient 0.1 CONFIG REQUIRED)
add_executable(my_client main.c)
set_target_properties(my_client PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES
  C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
target_link_libraries(my_client PRIVATE WireGuardClient::Client)
```

Configure with `-DCMAKE_PREFIX_PATH="/path/to/relocated SDK"`. The imported
target supplies the header, archive and `Threads::Threads`, without propagating
C++20 compile requirements. C++ consumers choose their own language standard.
The explicit archive alternative compiles C with `cc`, then links with `c++`:

```sh
cc -std=c17 -I"$SDK/include" -c main.c -o main.o
c++ main.o "$SDK/lib/libwireguard-client.a" -pthread -o my_client
```

Where pkg-config is available, set `PKG_CONFIG_PATH` to the SDK's
`lib/pkgconfig` (or selected libdir). `pkg-config --cflags wireguard-client`
supplies headers; `pkg-config --libs --static wireguard-client` includes
`-pthread -lstdc++ -lm`. Compile C separately and still use the C++ driver for
final linking. Preserve quoting/backslash escaping returned by pkg-config;
paths containing spaces must remain single arguments.

For a complete migration example, configure the installed
`share/wireguard-client/examples/portable-client` with `CMAKE_PREFIX_PATH`.
It builds `portable-client` and `portable-c17`. Provision only synthetic lab
keys over the private input pipe described in `integration.md`; these examples
do not load real user configuration. TLS remains an opt-in application
dependency. The example's old `WGC_SDK_ROOT` mode accepts a header/archive-only
layout for compatibility; the installed package mode is preferred.

The SDK's `deps.lock` identifies exact input archives and notices. Its
`patches/SecureTeardown.cmake` is the hash-checked lifetime patch recipe;
`patches/lwipopts.h` records the stack configuration. The CycloneDX 1.5 SBOM
lists the three bundled dependencies and source-archive SHA-256 values;
these hashes identify inputs, not the finished archive. `SHA256SUMS` records
all installed files except itself, including the finished archive, header,
metadata and notices. Verify it from the relocated SDK root with
`sha256sum -c share/wireguard-client/SHA256SUMS`. These are integrity records,
not signed publisher attestations. `build-info.txt` records the actual compiler
and configuration; retain it with independent candidate evidence.

Instrumented archives are diagnostic artifacts outside this SDK support matrix.
Their consumers must use the matching compiler and sanitizer options explicitly
at compilation and final linkage, for example `-fsanitize=address,undefined` or
the separate `-fsanitize=thread` configuration. Preserve those builds separately
from ordinary SDK prefixes. Installed exports deliberately propagate neither
sanitizer flags nor diagnostic runtime choices; the ordinary relocated SDK gate
does not qualify an instrumented package.

| Target / compiler / libc | Qualification scope |
| --- | --- |
| Linux x86_64, GCC 14.2.0, glibc 2.41 | Prior native Debug/Release suites; relocated SDK lane required for each candidate |
| Linux x86_64, Clang 19.1.7, glibc 2.41 | Prior native diagnostics and sanitizer lanes; relocated SDK lane required for each candidate |
| Linux x86_64, musl / fully static system runtime | Unverified |
| Windows, Apple, Android, ARM64 or another ABI | Unsupported; native port and peer/egress qualification required |

Run the `distribution` CTest label with `WGC_INTEROP_LAB_BINARY` set to the
current independently built local peer. For example, from the source directory:

```sh
cmake -S . -B /absolute/scratch/qualification -G Ninja \
  -DCMAKE_BUILD_TYPE=Release -DBUILD_TESTING=ON \
  -DWGC_INPUT_DIR=/absolute/verified-archives \
  -DWGC_INTEROP_LAB_BINARY=/absolute/scratch/interop-lab
cmake --build /absolute/scratch/qualification --parallel 4
ctest --test-dir /absolute/scratch/qualification --output-on-failure \
  --no-tests=error -L distribution
```

This explicit lane is mandatory for SDK qualification. Ordinary offline CTest
runs without the lab do not register peer lanes. Keep `--no-tests=error` above:
no registered distribution test is a qualification failure, never a skip/pass.
An enabled lane fails if bubblewrap, pkg-config or the peer is unavailable.
The lane installs and relocates the SDK,
builds C17/C++20 consumers with exported targets, explicit archive paths and
pkg-config, and checks their tunneled peer receipts. Bubblewrap exposes only
system tools and that consumer scratch directory, hiding the repository and
producer build without moving them. Offline build namespaces have no network.
Source/build absence is checked inside the namespace before compilation.
The lane inspects exported paths, archive members/symbols, linker maps and
ELF dependencies. Missing isolation or peer prerequisites fail this gate.

All production GCC/Clang objects, including upstream sodium's ordinary build,
use compiler file-prefix maps for the producer source and build roots. These
map diagnostics and DWARF to `/wireguard-client/source` and
`/wireguard-client/build` without changing vendor sources, language selection,
optimization or cryptographic options. The archive and linked consumers are
checked for the original producer paths; the independent consumer's own scratch
paths are distinguished explicitly. Debug builds retain their DWARF and line
tables. To debug a matching source/build checkout, use GDB mappings such as:

```text
set substitute-path /wireguard-client/source /actual/source
set substitute-path /wireguard-client/build /actual/build
```

Release qualification must run stress and the other release gates against these
exact remapped candidate archives; earlier binary hashes are historical proof.
