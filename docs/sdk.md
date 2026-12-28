# Link the Linux SDK

Use a separate install prefix for each ABI and build configuration. You can
move the whole directory, even to a path with spaces. Set `SDK` to that path.
For build instructions, see the [README](../README.md).

The archive bundles noisetun, lwIP and libsodium. Link with the C++ driver
and `-pthread`. System dependencies include libc, libstdc++, the compiler
runtime and threading. You may also see libm, librt and the glibc ELF loader.

## Linux musl archive

Extract the Linux release and run `sha256sum -c SHA256SUMS` at its root.
Set `SDK` to the directory matching your app.

| Directory | Target |
| --- | --- |
| `x86_64` | x86-64 |
| `arm_64` | AArch64 |
| `arm_hf` | ARMv7-A hard-float with VFP |
| `riscv_64` | 64-bit RISC-V |

Each directory contains the static library, headers, package metadata and
two fully static lab examples in `bin/`. Use the matching Dyne musl C and C++
compilers and pass `-static` at the final link. For ARM hard-float also pass
`-march=armv7-a+fp`. Keep glibc and musl objects separate.

The archive records the Dyne version in `build.txt`. To rebuild, enter
`source/`, put the matching compiler tools on PATH and set `CC` and `CXX`
to their absolute paths. For example, with the AArch64 toolchain:

```sh
export WGC_INPUT_DIR="$PWD/inputs"
bash ci/musl.sh arm_64 /absolute/scratch/build /absolute/scratch/sdk
```

Set `WGC_VERSION` to the release version without the leading `v` to match
the published metadata.

## CMake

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

## Verify the installation

From the SDK root, run `sha256sum -c share/wireguard-client/SHA256SUMS`.
The manifest covers every installed file except itself. These checksums
detect changes. They provide no publisher signature.

Under `share/wireguard-client`, check `build-info.txt` for the compiler and
configuration. The CycloneDX 1.5 SBOM identifies the three source archives
in `deps.lock`. The `patches` directory contains the teardown recipe and
lwIP configuration. For packaging, use relative install directories without
`..` components. You can stage the install with `DESTDIR`.

## Supported builds

Keep sanitizer builds separate. Compile and link consumers with the same
compiler and sanitizer flags as the archive. The exported target leaves
those flags to the caller.

| Target / compiler / libc | Qualification scope |
| --- | --- |
| Linux x86_64, GCC 14.2.0, glibc 2.41 | Prior native Debug/Release suites; relocated SDK lane required for each candidate |
| Linux x86_64, Clang 19.1.7, glibc 2.41 | Prior native diagnostics and sanitizer lanes; relocated SDK lane required for each candidate |
| Linux musl, four targets above | Cross-build, machine type and static linkage checks only |
| Windows, Apple, Android or another ABI | Unsupported; native port and peer/egress qualification required |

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
