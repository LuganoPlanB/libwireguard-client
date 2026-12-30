# Link the SDK

Choose [static Linux](#dyneorgmusl-sdk), [Windows x64](#windows-x64-sdk)
or a [native Linux build](maintenance.md#build-natively-on-linux-x86-64-with-glibc).
Set `SDK` to the directory containing `include/` and `lib/` for your target.
Keep each ABI and build configuration in a separate directory.

<a id="linux-musl-archive"></a>

## dyne.org/musl SDK

The [dyne.org/musl SDK](https://dyne.org/musl) provides the C and C++
cross-compilers. The [libwireguard-client prereleases](https://github.com/LuganoPlanB/libwireguard-client/releases)
provide the prebuilt client library, headers and examples. Download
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

To build the library yourself, [rebuild from the archive](maintenance.md#rebuild-from-the-client-archive).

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

## Verify the installation

From the SDK root, run `sha256sum -c share/wireguard-client/SHA256SUMS`.
The manifest covers every installed file except itself. These checksums
detect changes. They provide no publisher signature.

Under `share/wireguard-client`, check `build-info.txt` for the compiler and
configuration. The CycloneDX 1.5 SBOM identifies the three source archives
in `deps.lock`. The `patches` directory contains the teardown recipe and
lwIP configuration.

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

Extract the Release zip and open an x64 Visual Studio developer shell.
Use `/MT` for every object. Use `/MTd` only with a separate Debug SDK.
The archive bundles the engine, lwIP and libsodium. Windows system DLLs
are still required. No driver, service or elevation is needed.

Link with `ws2_32.lib synchronization.lib advapi32.lib uuid.lib`. For CMake, use the
[project above](#cmake) and add this line immediately after `project()`,
before creating any targets.

```cmake
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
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

Use `/std:c++20` for C++. Check the runtime flags when linking manually.

The zip contains `include/`, `lib/`, `share/wireguard-client/` and `source/`.
The latter contains matching first-party source and `inputs/` with the locked
upstream archives. Under `share/wireguard-client`, keep all notices, GPL license,
patch recipes, lock, SBOM, docs, examples, build info and `SHA256SUMS` together.
Verify every manifest entry after extraction, including paths containing spaces.
Checksums detect byte changes and do not authenticate the publisher. Existing
[release restrictions](dependencies.md) still block production release.
