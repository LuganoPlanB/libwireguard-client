# Link the SDK

Use a separate install prefix for each ABI and build configuration. You can
move the whole directory, even to a path with spaces. Set `SDK` to that path.
For build instructions, see the [README](../README.md).

For [Windows x64](#windows-x64-sdk), use the MSVC package. The instructions
below cover static cross-builds and native Linux builds.

<a id="linux-musl-archive"></a>

## dyne.org/musl SDK

The [dyne.org/musl SDK](https://dyne.org/musl) provides the C and C++
cross-compilers. The [libwireguard-client prereleases](https://github.com/LuganoPlanB/libwireguard-client/releases)
provide the prebuilt client library, headers and examples. If GitHub returns
404, sign in with an account that has access to the repository. Download
`libwireguard-client-VERSION-linux.tar.xz` once for all four targets.

### Choose the target ABI

Choose the directory for the machine that will **run** your app. The compiler
itself runs on an x86-64 Linux host. Each target directory includes
`lib/libwireguard-client.a`, `include/wireguard_client.h`, package metadata
and two fully static examples in `bin/`.

| Client directory | App target | Latest toolchain download | Compiler prefix |
| --- | --- | --- | --- |
| `x86_64` | x86-64 | [`dyne-gcc-musl-x86_64.tar.xz`](https://github.com/dyne/musl/releases/latest/download/dyne-gcc-musl-x86_64.tar.xz) | `x86_64-linux-musl` |
| `arm_64` | AArch64 | [`dyne-gcc-musl-arm_64.tar.xz`](https://github.com/dyne/musl/releases/latest/download/dyne-gcc-musl-arm_64.tar.xz) | `aarch64-linux-musl` |
| `arm_hf` | ARMv7-A hard-float | [`dyne-gcc-musl-arm_hf.tar.xz`](https://github.com/dyne/musl/releases/latest/download/dyne-gcc-musl-arm_hf.tar.xz) | `arm-linux-musleabihf` |
| `riscv_64` | 64-bit RISC-V | [`dyne-gcc-musl-riscv_64.tar.xz`](https://github.com/dyne/musl/releases/latest/download/dyne-gcc-musl-riscv_64.tar.xz) | `riscv64-linux-musl` |

The table links to the [latest toolchain release](https://github.com/dyne/musl/releases/latest).
Get its [SHA256SUMS.txt](https://github.com/dyne/musl/releases/latest/download/SHA256SUMS.txt)
or browse [Dyne’s download directory](https://files.dyne.org/?dir=musl).
See [dyne/musl](https://github.com/dyne/musl) for the compiler build recipes.

To match a client release, read the toolchain tag in its `build.txt` and
download that version from the [Dyne release history](https://github.com/dyne/musl/releases).
The client and toolchain use separate version numbers.

### Link a static AArch64 app

This Bash example uses [client 0.2.0](https://github.com/LuganoPlanB/libwireguard-client/releases/tag/v0.2.0) and the
[dyne.org/musl SDK v4.1.0](https://github.com/dyne/musl/releases/tag/v4.1.0).
Place the [client archive](https://github.com/LuganoPlanB/libwireguard-client/releases/download/v0.2.0/libwireguard-client-0.2.0-linux.tar.xz),
[AArch64 toolchain](https://github.com/dyne/musl/releases/download/v4.1.0/dyne-gcc-musl-arm_64.tar.xz)
and [toolchain checksums](https://github.com/dyne/musl/releases/download/v4.1.0/SHA256SUMS.txt)
in a new directory. Run the commands there. Extract each toolchain separately
because the archives share the same `dyne/` paths.

```sh
set -eu
export WGC_VERSION=0.2.0
client="$PWD/libwireguard-client-$WGC_VERSION-linux"
tar -xf "$client.tar.xz"
(cd "$client" && sha256sum --quiet -c SHA256SUMS)
cat "$client/build.txt"

grep '  dyne-gcc-musl-arm_64.tar.xz$' SHA256SUMS.txt | sha256sum -c -
tar -xf dyne-gcc-musl-arm_64.tar.xz
export PATH="$PWD/dyne/gcc-musl/bin:$PATH"
export CC="$PWD/dyne/gcc-musl/bin/aarch64-linux-musl-gcc"
export CXX="$PWD/dyne/gcc-musl/bin/aarch64-linux-musl-g++"
export SDK="$client/arm_64"
```

Save your C17 source as `main.c` in the same directory. Compile it with
the C compiler and link with the C++ driver.
The client bundles noisetun, lwIP and libsodium. Keep glibc objects out of
this build. For `arm_hf`, use the matching row above and add
`-march=armv7-a+fp` to both commands.

```sh
"$CC" -std=c17 -I"$SDK/include" -c main.c -o main.o
"$CXX" -static main.o "$SDK/lib/libwireguard-client.a" -pthread -o my_client
readelf -h my_client | grep Machine
```

Expect `AArch64` for this example. Check `readelf -l -d my_client` for the
absence of both `INTERP` and `NEEDED` entries. Run the app on the target
machine to verify its behavior.

### Rebuild from the client archive

The Linux archive includes the matching source and pinned inputs. With the
variables above still set, use CMake 3.20 or newer, Ninja, Bash and `readelf`
to rebuild offline. Keep the new install separate from the downloaded SDK.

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
Set `SDK="$scratch/sdk"` to link your app against the rebuilt library.
For CI, see [dyne/musl-action](https://github.com/dyne/musl-action) and
[how the release workflow selects one toolchain version](release.md#automated-prereleases).

## CMake

For a native Linux build, system dependencies include libc, libstdc++, the
compiler runtime and threading. You may also see libm, librt and the glibc
ELF loader. Enable both C and CXX in the consuming project.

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
| [dyne.org/musl SDK](https://dyne.org/musl), four targets above | Cross-build, machine type and static linkage checks only |
| Windows x64, native MSVC | Experimental; see the Windows SDK section and candidate-specific native evidence |
| Apple, Android or another ABI | Unsupported; native port and peer/egress qualification required |

## Windows x64 SDK

Use the native x64 Visual Studio developer environment, PowerShell 7, CMake
and Ninja. Run `pwsh -NoProfile -File ci/windows.ps1` to check the toolchain.
The production target uses C17 and private C++20 with static CRT: Release
`/MT`, Debug `/MTd`. Install each configuration into its own empty prefix.
The flattened `lib/wireguard-client.lib` contains the pinned engine, lwIP and
libsodium. No separate vendor library, header or runtime is needed by an app.

Link with `ws2_32.lib synchronization.lib advapi32.lib uuid.lib`. Static CRT
does not make the executable independent of Windows: system imports include
`KERNEL32.dll`, `WS2_32.dll`, `ADVAPI32.dll` and Windows API-set forwarding DLLs
selected by the SDK/toolset. Inspect the final executable's imports on the
target system. The SDK needs no Wintun, driver, service, route change or elevation.
Do not mix `/MD`, `/MDd`, Debug and Release objects with this archive.

Set the runtime before creating targets, and enable C and CXX:

```cmake
cmake_minimum_required(VERSION 3.20)
cmake_policy(SET CMP0091 NEW)
project(my_client LANGUAGES C CXX)
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
find_package(WireGuardClient 0.1 CONFIG REQUIRED)
add_executable(my_client main.c)
set_target_properties(my_client PROPERTIES C_STANDARD 17 C_STANDARD_REQUIRED YES
  C_EXTENSIONS OFF LINKER_LANGUAGE CXX)
target_link_libraries(my_client PRIVATE WireGuardClient::Client)
```

Configure with Ninja, `-DCMAKE_BUILD_TYPE=Release` and
`-DCMAKE_PREFIX_PATH="C:/path with spaces/SDK Release"`. Use the matching Debug
prefix with `-DCMAKE_BUILD_TYPE=Debug`. The package rejects an incompatible
runtime or configuration. C++20 consumers can set their own language standard.
For an explicit Release C17 link in the developer shell:

```text
cl /nologo /std:c17 /MT /I"C:\SDK\include" /c main.c /Fomain.obj
cl /nologo /MT main.obj "C:\SDK\lib\wireguard-client.lib" ws2_32.lib synchronization.lib advapi32.lib uuid.lib /Fe:my_client.exe
```

Use `/std:c++20` for a C++ consumer; use `/MTd` for Debug throughout. The
package guard cannot police an explicit link or later target flag overrides.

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

The zip contains `include/`, `lib/`, `share/wireguard-client/` and `source/`.
The latter contains matching first-party source and `inputs/` with the locked
upstream archives. Under `share/wireguard-client`, keep all notices, GPL license,
patch recipes, lock, SBOM, docs, examples, build info and `SHA256SUMS` together.
Verify every manifest entry after extraction, including paths containing spaces.
Checksums detect byte changes and do not authenticate the publisher. Existing
[release restrictions](dependencies.md) still block production release.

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
